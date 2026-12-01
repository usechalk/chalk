//! Product-analytics seam (hosted-only by construction).
//!
//! The console calls [`AnalyticsSink::capture`] from its auth middleware
//! when a sink is wired; `chalk serve` NEVER wires one, so a self-hosted
//! district's console cannot emit an event no matter how it is configured —
//! the privacy property is the absent impl, not a flag. Only the hosted
//! runtime (a separate, private codebase) supplies an implementation.
//!
//! Events are no-PII **by type**: the struct has fields for the route
//! template, method, actor *role*, and event name — there is nowhere to put
//! a student name, an email, a serial, or a raw URL (templates like
//! `/devices/:id` never contain the id).

/// One captured console interaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnalyticsEvent {
    /// `"console_pageview"` or `"console_action"`.
    pub name: &'static str,
    /// The axum route TEMPLATE (`/devices/:id/checkout`), never the real
    /// path — ids and query strings are structurally absent.
    pub route: String,
    pub method: String,
    /// The actor's role string (`admin`/`technician`/`read_only`), never
    /// their identity.
    pub role: String,
}

/// Where events go. Implementations must be fire-and-forget: a slow or
/// down analytics endpoint may never slow a console request.
pub trait AnalyticsSink: Send + Sync {
    fn capture(&self, event: AnalyticsEvent);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The event has room for exactly EventFields. The destructuring below
    /// names every field with no `..`, so adding one (an email, a path)
    /// stops this compiling until the spec and this list are changed too.
    #[test]
    fn conforms_to_tla_platform_seams_event_fields() {
        let spec = chalk_formal::Spec::load("PlatformSeams");
        let event = AnalyticsEvent {
            name: "console_pageview",
            route: "/devices/:id".to_string(),
            method: "GET".to_string(),
            role: "admin".to_string(),
        };
        let AnalyticsEvent {
            name,
            route,
            method,
            role,
        } = &event;
        assert!(!name.is_empty() && !route.is_empty() && !method.is_empty() && !role.is_empty());
        spec.assert_strings("EventFields", ["name", "route", "method", "role"]);

        // A sink is an object-safe, thread-safe seam a deployment plugs in.
        struct Count(std::sync::Mutex<usize>);
        impl AnalyticsSink for Count {
            fn capture(&self, _: AnalyticsEvent) {
                *self.0.lock().unwrap() += 1;
            }
        }
        let sink: std::sync::Arc<dyn AnalyticsSink> =
            std::sync::Arc::new(Count(std::sync::Mutex::new(0)));
        sink.capture(event);
    }
}
