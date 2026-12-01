//! Importing devices from a CSV (A2).
//!
//! # This screen does not change anything
//!
//! It reads a file and produces a *proposal*. The operator lands on the same
//! diff preview a bulk edit produces, sees every row with its old and new
//! values, and can strike individual ones out before committing. A spreadsheet
//! is the highest-leverage and least-reviewed input a district has — someone
//! sorts one column without extending the selection and the file still looks
//! fine — so it gets the same gate every other fleet-wide write gets.
//!
//! That is the third entry point ARCHITECTURE §6.4 anticipated, and it needed
//! no new preview surface.
//!
//! # Why the upload page explains the columns
//!
//! The export writes exactly the columns the import reads, so the shortest
//! path to a good file is "export, edit, import back". The page says so and
//! links to the export, because an operator who builds a file from scratch is
//! the one who ends up with a rejected column list.

use std::collections::HashSet;
use std::sync::Arc;

use askama::Template;
use axum::extract::{Multipart, Query, State};
use axum::response::{Html, IntoResponse, Redirect, Response};
use chalk_core::asset_csv::{self, IMPORTABLE_COLUMNS, REFERENCE_COLUMNS};
use chalk_core::csv_import::plan_csv_import;
use chalk_core::db::repository::{AssetRepository, ChangeSetRepository};
use chalk_core::models::asset::Asset;
use chalk_core::models::change_set::ChangeSetOp;
use serde::Deserialize;

use crate::AppState;

pub const IMPORT_PATH: &str = "/devices/import";

/// Largest file the upload will read.
///
/// 8 MB is roughly 60,000 rows of this schema — comfortably more than one plan
/// may carry, so the ceiling an operator actually hits is the plan's, which is
/// reported per-file rather than as a rejected upload.
pub const MAX_UPLOAD_BYTES: usize = crate::csrf::MULTIPART_BODY_LIMIT;

/// The CSRF middleware buffers the body before this route's limit applies, so
/// a limit above its cap would reject at 400 without the handler running.
const _: () = assert!(MAX_UPLOAD_BYTES <= crate::csrf::MULTIPART_BODY_LIMIT);

// ---------------------------------------------------------------------------
// The upload page
// ---------------------------------------------------------------------------

pub struct ImportView {
    pub importable: Vec<&'static str>,
    pub reference: Vec<&'static str>,
    pub error: String,
    pub csrf_token: String,
}

impl ImportView {
    pub fn has_error(&self) -> bool {
        !self.error.is_empty()
    }
}

#[derive(Template, askama_web::WebTemplate)]
#[template(path = "devices/import.html")]
pub struct ImportTemplate {
    pub view: ImportView,
    pub nav: crate::nav::Nav,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct ErrQuery {
    pub err: String,
}

impl ErrQuery {
    /// A closed set of codes rather than reflected text — the same rule every
    /// other device screen follows, so a crafted link cannot put arbitrary
    /// words on a page about to change a fleet.
    fn message(&self) -> String {
        match self.err.as_str() {
            "nofile" => "Choose a CSV file to import.".to_string(),
            "empty" => "That file has no rows to import.".to_string(),
            "toobig" => format!(
                "That file is larger than {} MB. Split it and import in parts.",
                MAX_UPLOAD_BYTES / (1024 * 1024)
            ),
            "notutf8" => "That file is not text Chalk can read. Save it as CSV \
                          (UTF-8) and try again."
                .to_string(),
            "unreadable" => "That file could not be read as a CSV.".to_string(),
            "failed" => "Could not work out what the file would change.".to_string(),
            "changed" => "A device that file names moved to another school while it was \
                          being read. Upload it again to see what it would do now."
                .to_string(),
            _ => String::new(),
        }
    }
}

/// `GET /devices/import`
pub async fn import_form(
    State(state): State<Arc<AppState>>,
    Query(q): Query<ErrQuery>,
    axum::Extension(csrf): axum::Extension<crate::csrf::CsrfToken>,
) -> Response {
    render(ImportTemplate {
        view: ImportView {
            importable: IMPORTABLE_COLUMNS.to_vec(),
            reference: REFERENCE_COLUMNS.to_vec(),
            error: q.message(),
            csrf_token: csrf.0,
        },
        nav: crate::nav::Nav::new(&state.config, "devices"),
    })
}

// ---------------------------------------------------------------------------
// The upload
// ---------------------------------------------------------------------------

/// `POST /devices/import` — read the file, plan it, and show the preview.
///
/// Nothing is written here. On success the operator is redirected to the diff
/// preview, which is where the decision actually gets made.
pub async fn import_submit(
    State(state): State<Arc<AppState>>,
    axum::Extension(actor): axum::Extension<chalk_core::models::console_user::Actor>,
    axum::Extension(principal): axum::Extension<crate::authz::Principal>,
    mut multipart: Multipart,
) -> Response {
    let (Some(assets), Some(sets)) = (state.assets.clone(), state.change_sets.clone()) else {
        return not_configured();
    };

    let bytes = match read_upload(&mut multipart).await {
        Ok(Some(b)) => b,
        Ok(None) => return back("nofile"),
        Err(code) => return back(code),
    };
    if bytes.is_empty() {
        return back("empty");
    }
    // Rejected before parsing rather than after: the CSV reader would happily
    // treat a spreadsheet or a PDF as one enormous single-column row and
    // report four thousand unmatched lines instead of "this is not a CSV".
    if std::str::from_utf8(&bytes).is_err() {
        return back("notutf8");
    }

    let (rows, mut errors) = asset_csv::parse(&bytes);
    if rows.is_empty() && errors.is_empty() {
        return back("empty");
    }

    // D8, the second of three doors. A row whose type this plan does not cover
    // is rejected **by line**, alongside every other unusable row, rather than
    // failing the whole file: a district on the free tier uploading a mixed
    // inventory should get their Chromebooks and a list of what was left out.
    let modules = &state.config.modules;
    let (rows, refused): (Vec<_>, Vec<_>) = rows
        .into_iter()
        .partition(|r| r.asset_type.is_none_or(|t| modules.allows_asset_type(t)));
    for row in refused {
        let t = row.asset_type.unwrap_or_default();
        errors.push(chalk_core::asset_csv::CsvRowError {
            line: row.line,
            message: modules.asset_type_refusal(t),
        });
    }

    // The site boundary (GP-2), by line like the plan gate above: a scoped
    // operator's file may only touch devices at their own schools, and may
    // only create devices (which a CSV places at no school) with the
    // unassigned-pool grant. Unchecked, a building technician could rewrite
    // any device in the district by serial.
    let rows = if principal.scope.schools().is_none() {
        rows
    } else {
        let mut inside = Vec::with_capacity(rows.len());
        for row in rows {
            match out_of_scope_reason(&assets, &principal, &row).await {
                None => inside.push(row),
                Some(message) => errors.push(chalk_core::asset_csv::CsvRowError {
                    line: row.line,
                    message,
                }),
            }
        }
        inside
    };

    // The plan records who uploaded it — the person, not a shared label.
    match plan_csv_import(&assets, &sets, &rows, &errors, &actor.audit_actor()).await {
        Ok(plan) if principal.scope.schools().is_some() => {
            // The boundary once more, against the devices the planner itself
            // matched. The per-row check and the planner each look a device
            // up; one moved to another school (or enrolled there under a
            // serial the file names) between the two lookups would otherwise
            // be planned on the strength of the first answer.
            match plan_leaves_boundary(&assets, &sets, &principal, &plan.change_set_id).await {
                Ok(false) => preview(&plan),
                verdict => {
                    if let Err(e) = &verdict {
                        tracing::error!("could not re-check a CSV import plan: {e}");
                    }
                    if let Err(e) = sets.discard_change_set(&plan.change_set_id).await {
                        tracing::error!("could not discard an out-of-bounds CSV plan: {e}");
                    }
                    back(if verdict.is_ok() { "changed" } else { "failed" })
                }
            }
        }
        Ok(plan) => preview(&plan),
        Err(e) => {
            tracing::error!("could not plan a CSV import: {e}");
            back("failed")
        }
    }
}

/// Log a planned import and send the operator to its preview.
fn preview(plan: &chalk_core::csv_import::CsvImportPlan) -> Response {
    tracing::info!(
        "csv import planned {} items ({} new, {} updated, {} rejected)",
        plan.item_count,
        plan.created_count,
        plan.updated_count,
        plan.rejected.len()
    );
    Redirect::to(&format!(
        "{}/{}",
        crate::preview::PREVIEW_PATH,
        plan.change_set_id
    ))
    .into_response()
}

/// The site rule for one import target, stated once for the per-row check
/// and the plan re-check: an existing device is inside the boundary when its
/// school is; a new one — which a CSV places at no school — only with the
/// unassigned-pool grant.
pub(crate) fn target_in_boundary(
    principal: &crate::authz::Principal,
    target: Option<&Asset>,
) -> bool {
    principal.permits_school(target.and_then(|a| a.school_org_sourced_id.as_deref()))
}

/// Whether the plan the planner produced touches anything outside the
/// principal's boundary, judged by [`target_in_boundary`] against the devices
/// as they are now.
async fn plan_leaves_boundary(
    assets: &Arc<dyn AssetRepository>,
    sets: &Arc<dyn ChangeSetRepository>,
    principal: &crate::authz::Principal,
    change_set_id: &str,
) -> chalk_core::error::Result<bool> {
    let items = chalk_core::db::repository::fetch_window(
        0,
        chalk_core::change_plan::MAX_PLAN_ITEMS,
        |page| sets.list_items(change_set_id, None, page),
    )
    .await?
    .items;
    let mut checked: HashSet<&str> = HashSet::new();
    for item in &items {
        let inside = match (&item.op, item.asset_id.as_deref()) {
            (ChangeSetOp::Create, _) | (_, None) => target_in_boundary(principal, None),
            (_, Some(id)) => {
                if !checked.insert(id) {
                    continue;
                }
                match assets.get_asset(id).await? {
                    Some(device) => target_in_boundary(principal, Some(&device)),
                    None => false,
                }
            }
        };
        if !inside {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Why a row falls outside the principal's site boundary, or `None` when it
/// is inside. Looks the row up the way the plan will (serial first, then
/// every device carrying the tag), so the boundary and the plan agree about
/// which device a row means.
async fn out_of_scope_reason(
    assets: &Arc<dyn AssetRepository>,
    principal: &crate::authz::Principal,
    row: &asset_csv::AssetCsvRow,
) -> Option<String> {
    let (field, value) = row.match_key()?;
    let matches: Vec<Asset> = match field {
        "serial_number" => match assets.get_asset_by_serial(value).await {
            Ok(found) => found.into_iter().collect(),
            Err(_) => return Some("could not be checked against your schools".into()),
        },
        _ => match assets.find_assets_by_asset_tag(value).await {
            Ok(found) => found,
            Err(_) => return Some("could not be checked against your schools".into()),
        },
    };
    if matches.is_empty() {
        return (!target_in_boundary(principal, None)).then(|| {
            "would add a new device with no school, which your access does not cover".into()
        });
    }
    matches
        .iter()
        .any(|a| !target_in_boundary(principal, Some(a)))
        .then(|| format!("{value:?} is a device at a school outside your access"))
}

/// Pull the first file field out of the upload.
///
/// Returns `Ok(None)` when the form arrived with no file at all, which is what
/// a browser sends when the operator submits an empty picker.
async fn read_upload(multipart: &mut Multipart) -> Result<Option<Vec<u8>>, &'static str> {
    while let Some(field) = multipart.next_field().await.map_err(|e| {
        tracing::warn!("csv upload could not be read: {e}");
        // Axum's own body limit surfaces here, and it is the likely reason a
        // real upload fails — say so rather than "unreadable".
        "toobig"
    })? {
        if field.name() != Some("file") {
            continue;
        }
        let data = field.bytes().await.map_err(|e| {
            tracing::warn!("csv upload body could not be read: {e}");
            "toobig"
        })?;
        if data.is_empty() {
            return Ok(None);
        }
        return Ok(Some(data.to_vec()));
    }
    Ok(None)
}

// ---------------------------------------------------------------------------
// Plumbing
// ---------------------------------------------------------------------------

fn back(code: &str) -> Response {
    Redirect::to(&format!("{IMPORT_PATH}?err={code}")).into_response()
}

fn render<T: Template>(template: T) -> Response {
    match template.render() {
        Ok(body) => Html(body).into_response(),
        Err(e) => {
            tracing::error!("import render failed: {e}");
            (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                Html("<h1>Devices</h1><p>The import page could not be loaded.</p>".to_string()),
            )
                .into_response()
        }
    }
}

fn not_configured() -> Response {
    (
        axum::http::StatusCode::NOT_FOUND,
        Html("<h1>Devices</h1><p>Importing is not enabled here.</p>".to_string()),
    )
        .into_response()
}

#[cfg(test)]
mod tests;
