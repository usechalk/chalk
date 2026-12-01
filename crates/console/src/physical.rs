//! Physical inventory (WS-13): scan lookup, label sheets, and audit mode.
//!
//! All three surfaces are built for a barcode scanner in keyboard-wedge mode —
//! a device that types what it reads and presses Enter. That constraint keeps
//! the whole workstream free of hardware dependencies: every flow here is a
//! text input and a form submit, and a human with a keyboard can drive it
//! identically (which is also how the tests drive it).

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use askama::Template;
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Redirect, Response};
use chalk_core::db::repository::AssetRepository;
use chalk_core::models::asset::{Asset, AssetFilter};
use chalk_core::models::common::OrgType;
use serde::Deserialize;

use crate::devices::DevicesQuery;
use crate::AppState;

pub const SCAN_PATH: &str = "/devices/scan";
pub const LABELS_PATH: &str = "/devices/labels";
pub const AUDIT_PATH: &str = "/devices/audit";

/// The most labels one sheet will render. Stated on the page when it bites —
/// a silently truncated sheet reads as "covered everything" when it didn't.
pub const MAX_LABELS: i64 = 1_000;

/// The most devices an audit scope may hold. Same honesty rule as
/// [`MAX_LABELS`]: the page says so rather than silently reconciling a subset.
pub const MAX_AUDIT_SCOPE: i64 = 5_000;

// ---------------------------------------------------------------------------
// Scan lookup
// ---------------------------------------------------------------------------

/// An identifier a scanned code is tried against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanKey {
    AssetTag,
    SerialNumber,
}

impl ScanKey {
    /// The order a sticker is trusted: the asset tag the district printed,
    /// then the manufacturer's serial. One order for the scan box, the audit's
    /// reconciliation and what a label encodes, so a printed label always
    /// scans back to the device it was printed for.
    pub const ORDER: [ScanKey; 2] = [ScanKey::AssetTag, ScanKey::SerialNumber];

    pub fn as_str(self) -> &'static str {
        match self {
            ScanKey::AssetTag => "asset_tag",
            ScanKey::SerialNumber => "serial_number",
        }
    }

    /// This identifier on a device, when it has a usable one.
    fn of(self, asset: &Asset) -> Option<&str> {
        match self {
            ScanKey::AssetTag => asset.asset_tag.as_deref(),
            ScanKey::SerialNumber => asset.serial_number.as_deref(),
        }
        .filter(|v| !v.trim().is_empty())
    }
}

/// Resolve one scanned code to assets, in [`ScanKey::ORDER`]: every device
/// carrying it as its asset tag or, when none does, the device carrying it as
/// its serial.
///
/// Multiple hits are possible — duplicate tags exist in real inventories — and
/// the caller decides what ambiguity means for its surface.
pub async fn resolve_scan(assets: &Arc<dyn AssetRepository>, code: &str) -> Vec<Asset> {
    let code = code.trim();
    if code.is_empty() {
        return Vec::new();
    }
    for key in ScanKey::ORDER {
        let hits = match key {
            ScanKey::AssetTag => assets.find_assets_by_asset_tag(code).await.ok(),
            ScanKey::SerialNumber => assets
                .get_asset_by_serial(code)
                .await
                .ok()
                .map(|hit| hit.into_iter().collect()),
        }
        .unwrap_or_default();
        if !hits.is_empty() {
            return hits;
        }
    }
    Vec::new()
}

/// The in-memory twin of [`resolve_scan`] over a loaded set of devices, for
/// the audit, which resolves every scanned code on every scan and must not
/// pay two queries each time. Same order, same answer.
pub(crate) struct ScanIndex<'a> {
    by_key: [HashMap<&'a str, Vec<&'a Asset>>; 2],
}

impl<'a> ScanIndex<'a> {
    pub(crate) fn new(devices: &'a [Asset]) -> Self {
        let mut by_key = [HashMap::new(), HashMap::new()];
        for (slot, key) in by_key.iter_mut().zip(ScanKey::ORDER) {
            for a in devices {
                if let Some(v) = key.of(a) {
                    slot.entry(v).or_insert_with(Vec::new).push(a);
                }
            }
        }
        Self { by_key }
    }

    /// The devices `code` names, in [`ScanKey::ORDER`].
    pub(crate) fn resolve(&self, code: &str) -> &[&'a Asset] {
        self.by_key
            .iter()
            .find_map(|slot| slot.get(code.trim()).filter(|hits| !hits.is_empty()))
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct ScanQuery {
    pub code: String,
}

/// `GET /devices/scan?code=…` — jump straight to the device a scanner read.
///
/// One hit goes to the device page; anything else (none, or a duplicated tag)
/// lands on the inventory searched for the code, whose empty and multi-row
/// states already say the right things. Hits outside the principal's site
/// boundary are dropped first, so a scan never discloses another school's
/// device id.
pub async fn scan(
    State(state): State<Arc<AppState>>,
    Query(q): Query<ScanQuery>,
    axum::Extension(principal): axum::Extension<crate::authz::Principal>,
) -> Response {
    let Some(assets) = state.assets.clone() else {
        return not_configured();
    };
    let hits: Vec<Asset> = resolve_scan(&assets, &q.code)
        .await
        .into_iter()
        .filter(|a| principal.permits_school(a.school_org_sourced_id.as_deref()))
        .collect();
    if let [only] = hits.as_slice() {
        return Redirect::to(&format!("/devices/{}", only.id)).into_response();
    }
    let search = urlencoding::encode(q.code.trim()).into_owned();
    Redirect::to(&format!("/devices?q={search}")).into_response()
}

// ---------------------------------------------------------------------------
// Label sheets
// ---------------------------------------------------------------------------

/// One printable label.
pub struct LabelView {
    /// Inline SVG markup for the QR code. Sized by CSS, crisp at any print
    /// resolution — the reason this is SVG and not a PNG data URI.
    pub qr_svg: String,
    pub asset_tag: String,
    pub serial_number: String,
    pub model: String,
}

#[derive(Template, askama_web::WebTemplate)]
#[template(path = "devices/labels.html")]
pub struct LabelsTemplate {
    pub labels: Vec<LabelView>,
    /// Total devices the filter matched, so the page can state truncation.
    pub total: i64,
    pub max_labels: i64,
    /// The filtered inventory URL these labels came from, to go back to.
    pub back_href: String,
}

impl LabelsTemplate {
    pub fn truncated(&self) -> bool {
        self.total > self.max_labels
    }
}

/// What one label's QR encodes: the first identifier in [`ScanKey::ORDER`]
/// the device actually has, which is what the scan lookup resolves first. A
/// label for a device with neither tag nor serial would scan to nothing, so
/// those devices get no label and the sheet says how many were skipped.
///
/// "Has" means a non-blank value: a tag stored as an empty string used to
/// win over a real serial and leave the device with no label at all.
pub(crate) fn qr_payload(asset: &Asset) -> Option<String> {
    ScanKey::ORDER
        .iter()
        .find_map(|k| k.of(asset))
        .map(str::to_string)
}

/// What a label prints for an identifier: the value, or a dash for none.
fn printed(value: &Option<String>) -> String {
    value
        .as_deref()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or("—")
        .to_string()
}

fn qr_svg(payload: &str) -> Option<String> {
    let code = qrcode::QrCode::new(payload.as_bytes()).ok()?;
    Some(
        code.render::<qrcode::render::svg::Color>()
            .quiet_zone(false)
            .build(),
    )
}

/// `GET /devices/labels?…` — the current filtered view, as a printable sheet
/// of QR labels. Reuses [`DevicesQuery`] exactly like the CSV export: "give me
/// labels for the 400 Chromebooks at the middle school" is a filter, not a
/// separate picker.
pub async fn labels(
    State(state): State<Arc<AppState>>,
    Query(query): Query<DevicesQuery>,
    axum::Extension(principal): axum::Extension<crate::authz::Principal>,
) -> Response {
    let Some(assets) = state.assets.clone() else {
        return not_configured();
    };
    // Windowed: one listing is clamped to `MAX_PAGE_LIMIT` (500) rows, so a
    // single request for MAX_LABELS silently printed 500 labels for a
    // 501-1,000 device filter and the sheet claimed to be complete.
    let page = match assets
        .list_assets_window(
            &principal.scope_asset_filter(query.to_asset_filter()),
            0,
            MAX_LABELS,
        )
        .await
    {
        Ok(p) => p,
        Err(e) => {
            tracing::error!("label sheet query failed: {e}");
            return load_failed();
        }
    };

    let labels: Vec<LabelView> = page
        .items
        .iter()
        .filter_map(|a| {
            let payload = qr_payload(a)?;
            Some(LabelView {
                qr_svg: qr_svg(&payload)?,
                asset_tag: printed(&a.asset_tag),
                serial_number: printed(&a.serial_number),
                model: a.model.clone().unwrap_or_default(),
            })
        })
        .collect();

    let back = {
        let pairs = query.filter_pairs();
        if pairs.is_empty() {
            "/devices".to_string()
        } else {
            format!(
                "/devices?{}",
                serde_urlencoded::to_string(&pairs).unwrap_or_default()
            )
        }
    };

    LabelsTemplate {
        labels,
        total: page.total,
        max_labels: MAX_LABELS,
        back_href: back,
    }
    .into_response()
}

/// `GET /devices/labels/{id}` — one device's label, for the sticker that got
/// damaged or the device that just arrived. Another school's device reads as
/// absent, like its detail page.
pub async fn label_one(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    axum::Extension(principal): axum::Extension<crate::authz::Principal>,
) -> Response {
    let Some(assets) = state.assets.clone() else {
        return not_configured();
    };
    let asset = match assets.get_asset(&id).await {
        Ok(Some(a)) if principal.permits_school(a.school_org_sourced_id.as_deref()) => a,
        Ok(_) => return not_found(),
        Err(e) => {
            tracing::error!("label lookup failed: {e}");
            return load_failed();
        }
    };
    let labels = qr_payload(&asset)
        .and_then(|p| qr_svg(&p))
        .map(|qr_svg| LabelView {
            qr_svg,
            asset_tag: printed(&asset.asset_tag),
            serial_number: printed(&asset.serial_number),
            model: asset.model.clone().unwrap_or_default(),
        })
        .into_iter()
        .collect();
    LabelsTemplate {
        labels,
        total: 1,
        max_labels: MAX_LABELS,
        back_href: format!("/devices/{id}"),
    }
    .into_response()
}

// ---------------------------------------------------------------------------
// Audit mode
// ---------------------------------------------------------------------------

/// The audit form's whole state, round-tripped on every scan.
///
/// The server holds nothing between requests: previously scanned codes ride in
/// a hidden field and the reconciliation is recomputed from scratch each time.
/// That makes an audit interruptible (the page *is* the state — bookmark it,
/// lose the session, nothing is half-written) and trivially testable.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct AuditForm {
    /// `orgs.sourced_id` of the school being walked.
    pub school: String,
    /// Optional org-unit path prefix narrowing the walk.
    pub ou: String,
    /// Previously scanned codes, newline-separated.
    pub scanned: String,
    /// The code just scanned, if any.
    pub code: String,
    /// Round-tripped so the re-rendered form can carry the same token the
    /// cookie holds (the middleware only surfaces it on GET).
    pub csrf_token: String,
}

impl AuditForm {
    /// Every code scanned so far, oldest first, deduplicated — scanning a
    /// device twice on a walk is inevitable and means nothing.
    pub fn all_codes(&self) -> Vec<String> {
        let mut seen = HashSet::new();
        self.scanned
            .lines()
            .chain(std::iter::once(self.code.as_str()))
            .map(str::trim)
            .filter(|c| !c.is_empty())
            .filter(|c| seen.insert(c.to_string()))
            .map(str::to_string)
            .collect()
    }

    pub fn scoped(&self) -> bool {
        !self.school.trim().is_empty() || !self.ou.trim().is_empty()
    }
}

/// One expected device, as the audit page shows it.
pub struct AuditRow {
    pub id: String,
    pub label: String,
    pub model: String,
    pub status: &'static str,
}

/// A scan that resolved to a device outside the scope, or to nothing.
pub struct StrayRow {
    pub code: String,
    /// Empty when the code resolved to nothing at all.
    pub device_id: String,
    pub note: String,
}

pub struct SchoolOption {
    pub sourced_id: String,
    pub name: String,
    pub selected: bool,
}

#[derive(Template, askama_web::WebTemplate)]
#[template(path = "devices/audit.html")]
pub struct AuditTemplate {
    pub nav: crate::nav::Nav,
    pub form: AuditForm,
    pub schools: Vec<SchoolOption>,
    /// All scanned codes, for the hidden field.
    pub scanned_joined: String,
    pub scanned_count: usize,
    pub expected_total: i64,
    pub found: Vec<AuditRow>,
    pub missing: Vec<AuditRow>,
    pub strays: Vec<StrayRow>,
    /// True when the scope exceeded [`MAX_AUDIT_SCOPE`] and the page must say
    /// the reconciliation is partial.
    pub scope_truncated: bool,
    pub csrf_token: String,
}

impl AuditTemplate {
    pub fn started(&self) -> bool {
        self.form.scoped()
    }

    /// The most devices one audit reconciles ([`MAX_AUDIT_SCOPE`]), for the
    /// truncation warning. The warning used to say the scope "holds more
    /// than" its own total, which is both false and silent about the cap.
    pub fn scope_cap(&self) -> String {
        crate::table::thousands(MAX_AUDIT_SCOPE)
    }

    /// How many devices the scope holds, grouped for reading.
    pub fn expected_label(&self) -> String {
        crate::table::thousands(self.expected_total)
    }
}

fn audit_row(a: &Asset) -> AuditRow {
    AuditRow {
        id: a.id.clone(),
        label: qr_payload(a).unwrap_or_else(|| a.id.clone()),
        model: a.model.clone().unwrap_or_default(),
        status: crate::devices::status_label(a.status),
    }
}

/// The audit's reconciliation, as a pure function of the scope and the
/// scanned codes: which expected devices were found, which are missing, and
/// which codes no expected device accounts for.
///
/// A code means what the scan box says it means ([`ScanIndex`]): tag first,
/// so scanning one device's sticker can never tick off a different device
/// whose *serial* happens to read the same. And a code finds a device only
/// when it names exactly one: a tag carried by two expected devices says one
/// of them is here, not which, so it finds neither and stays on the list
/// until the serial settles it — ticking both would hide the one that is
/// actually missing, which is the finding an audit exists to produce.
///
/// Every code that names a found device is accounted for — scanning a
/// device's tag sticker *and* the serial on its underside is one device
/// found, not one found plus a "not in this scope" stray for the same device.
pub(crate) struct Reconciliation<'a> {
    pub found: Vec<&'a Asset>,
    pub missing: Vec<&'a Asset>,
    pub unmatched_codes: Vec<&'a str>,
}

pub(crate) fn reconcile<'a>(expected: &'a [Asset], codes: &'a [String]) -> Reconciliation<'a> {
    let index = ScanIndex::new(expected);
    let found_ids: HashSet<&str> = codes
        .iter()
        .filter_map(|c| match index.resolve(c) {
            [only] => Some(only.id.as_str()),
            _ => None,
        })
        .collect();
    let (found, missing): (Vec<&Asset>, Vec<&Asset>) = expected
        .iter()
        .partition(|a| found_ids.contains(a.id.as_str()));
    let unmatched_codes = codes
        .iter()
        .map(String::as_str)
        .filter(|c| {
            !index
                .resolve(c)
                .iter()
                .any(|a| found_ids.contains(a.id.as_str()))
        })
        .collect();
    Reconciliation {
        found,
        missing,
        unmatched_codes,
    }
}

/// What an unexpected scan turns out to be, by how many devices the whole
/// inventory resolves it to, and what the audit page says about it.
pub(crate) fn stray_kind(hits: usize) -> (&'static str, &'static str) {
    match hits {
        0 => ("absent", "Not in the inventory at all"),
        1 => ("elsewhere", "In the inventory, but not in this scope"),
        _ => (
            "ambiguous",
            "Ambiguous — more than one device carries this tag",
        ),
    }
}

/// The schools an operator may pick: only those inside their site boundary.
/// Offering another school's audit ended in an empty expected list, so every
/// device the auditor scanned read as "not in this scope".
async fn school_options(
    state: &AppState,
    principal: &crate::authz::Principal,
    selected: &str,
) -> Vec<SchoolOption> {
    match state.repo.list_orgs().await {
        Ok(orgs) => orgs
            .into_iter()
            .filter(|o| o.org_type == OrgType::School)
            .filter(|o| principal.permits_school(Some(&o.sourced_id)))
            .map(|o| SchoolOption {
                selected: o.sourced_id == selected,
                sourced_id: o.sourced_id,
                name: o.name,
            })
            .collect(),
        Err(e) => {
            tracing::warn!("could not load schools for the audit picker: {e}");
            Vec::new()
        }
    }
}

/// `GET`/`POST /devices/audit` — scan a room against what the inventory says
/// should be there.
///
/// GET renders the scope picker; each scan POSTs the whole state back and the
/// reconciliation is recomputed. Missing means "expected in this scope, not
/// yet scanned" — it shrinks toward zero as the walk proceeds, and what is
/// left at the end is the finding.
pub async fn audit_page(
    State(state): State<Arc<AppState>>,
    axum::Extension(csrf): axum::Extension<crate::csrf::CsrfToken>,
    axum::Extension(principal): axum::Extension<crate::authz::Principal>,
) -> Response {
    render_audit(state, csrf, principal, AuditForm::default()).await
}

/// `POST /devices/audit` — one more scan, or a scope change; same page.
pub async fn audit_scan(
    State(state): State<Arc<AppState>>,
    axum::Extension(principal): axum::Extension<crate::authz::Principal>,
    axum::Form(form): axum::Form<AuditForm>,
) -> Response {
    // The middleware has already validated this token against the cookie —
    // it is safe to re-embed, and on POST it is the only place it lives.
    let csrf = crate::csrf::CsrfToken(form.csrf_token.clone());
    render_audit(state, csrf, principal, form).await
}

async fn render_audit(
    state: Arc<AppState>,
    csrf: crate::csrf::CsrfToken,
    principal: crate::authz::Principal,
    form: AuditForm,
) -> Response {
    let Some(assets) = state.assets.clone() else {
        return not_configured();
    };

    let schools = school_options(&state, &principal, &form.school).await;

    let (expected, expected_total) = if form.scoped() {
        let filter = principal.scope_asset_filter(AssetFilter {
            school_org_sourced_id: Some(form.school.trim().to_string()).filter(|s| !s.is_empty()),
            org_unit_path_prefix: Some(form.ou.trim().to_string()).filter(|s| !s.is_empty()),
            ..AssetFilter::default()
        });
        // Windowed for the same reason as the label sheet: one listing is
        // clamped to 500 rows, so a 501-5,000 device scope reconciled its
        // first 500, called the rest "not in this scope" when scanned, and
        // never said it was partial.
        match assets.list_assets_window(&filter, 0, MAX_AUDIT_SCOPE).await {
            Ok(p) => (p.items, p.total),
            Err(e) => {
                tracing::error!("audit scope query failed: {e}");
                return load_failed();
            }
        }
    } else {
        (Vec::new(), 0)
    };

    let codes = form.all_codes();
    let rec = reconcile(&expected, &codes);
    let found: Vec<AuditRow> = rec.found.iter().map(|a| audit_row(a)).collect();
    let missing: Vec<AuditRow> = rec.missing.iter().map(|a| audit_row(a)).collect();

    // Everything scanned that is not accounted for by the scope: a device
    // from another school (misplaced — the audit's other finding) or a code
    // the inventory has never heard of.
    let mut strays = Vec::new();
    for code in rec.unmatched_codes {
        let hits = resolve_scan(&assets, code).await;
        let (_, note) = stray_kind(hits.len());
        strays.push(StrayRow {
            code: code.to_string(),
            // Linked only when it is one device the auditor may open:
            // another school's device id is not theirs to see, but "it is
            // misplaced" is.
            device_id: match hits.as_slice() {
                [a] if principal.permits_school(a.school_org_sourced_id.as_deref()) => a.id.clone(),
                _ => String::new(),
            },
            note: note.to_string(),
        });
    }

    AuditTemplate {
        nav: crate::nav::Nav::new(&state.config, "devices"),
        scanned_joined: codes.join("\n"),
        scanned_count: codes.len(),
        expected_total,
        found,
        missing,
        strays,
        scope_truncated: expected_total > MAX_AUDIT_SCOPE,
        form,
        schools,
        csrf_token: csrf.0,
    }
    .into_response()
}

// ---------------------------------------------------------------------------

fn not_configured() -> Response {
    (
        axum::http::StatusCode::NOT_FOUND,
        axum::response::Html("<h1>Devices are not available here.</h1>".to_string()),
    )
        .into_response()
}

fn not_found() -> Response {
    (
        axum::http::StatusCode::NOT_FOUND,
        axum::response::Html("<h1>No such device.</h1>".to_string()),
    )
        .into_response()
}

fn load_failed() -> Response {
    (
        axum::http::StatusCode::INTERNAL_SERVER_ERROR,
        axum::response::Html("<h1>Could not load the inventory.</h1>".to_string()),
    )
        .into_response()
}

#[cfg(test)]
pub(crate) mod tests;
