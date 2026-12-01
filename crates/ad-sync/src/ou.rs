//! Organizational Unit path resolution for Active Directory.

/// Escape special characters in an LDAP DN component value.
///
/// Characters `,`, `+`, `"`, `\`, `<`, `>`, and `;` are escaped with a backslash
/// per RFC 4514 to prevent DN injection or malformed distinguished names.
///
/// RFC 4514 also requires a leading `#` or space and a trailing space to be
/// escaped (a leading `#` otherwise reads as a hex-encoded value).
pub fn escape_dn_value(val: &str) -> String {
    let mut escaped = val
        .replace('\\', "\\\\")
        .replace(',', "\\,")
        .replace('+', "\\+")
        .replace('"', "\\\"")
        .replace('<', "\\<")
        .replace('>', "\\>")
        .replace(';', "\\;");
    if escaped.starts_with('#') || escaped.starts_with(' ') {
        escaped.insert(0, '\\');
    }
    // A lone space was already escaped as a leading one.
    if val.len() > 1 && val.ends_with(' ') {
        escaped.insert(escaped.len() - 1, '\\');
    }
    escaped
}

/// Resolve an OU path template by replacing `{school}` and `{grade}` placeholders.
///
/// Templates like `/Students/{school}/{grade}` become `/Students/Lincoln HS/09`.
/// The result is still a slash path: [`template_to_dn`] DN-escapes each
/// component exactly once when it builds the DN, so the values are NOT
/// escaped here (escaping twice turned `Lincoln, HS` into an OU literally
/// named `Lincoln\, HS`). A `/` inside a value would split it into extra OU
/// levels, so it becomes `-`.
pub fn resolve_ou_path(template: &str, school_name: &str, grade: &str) -> String {
    template
        .replace("{school}", &path_component(school_name))
        .replace("{grade}", &path_component(grade))
}

/// A placeholder value made safe for the slash path: a `/` becomes `-` (it
/// would add an OU level) and surrounding whitespace goes (`Lincoln HS ` and
/// `Lincoln HS` are one school, not two OUs).
fn path_component(value: &str) -> String {
    value.trim().replace('/', "-")
}

/// Split a DN into its first RDN and the parent DN, honouring RFC 4514
/// escapes: `CN=Doe\, John,OU=Students,DC=x` splits after `John`, not after
/// `Doe\`. A DN with no unescaped comma is all RDN, with an empty parent.
pub fn split_rdn(dn: &str) -> (&str, &str) {
    let mut escaped = false;
    for (i, c) in dn.char_indices() {
        if escaped {
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if c == ',' {
            return (&dn[..i], dn[i + 1..].trim_start());
        }
    }
    (dn, "")
}

/// The same entry under a new parent: `CN=Jo,OU=A,DC=x` re-parented to
/// `OU=B,DC=x` is `CN=Jo,OU=B,DC=x`. What a modifyDN that keeps the RDN
/// leaves behind.
pub fn reparent(dn: &str, new_parent: &str) -> String {
    let (rdn, _) = split_rdn(dn);
    format!("{rdn},{new_parent}")
}

/// The attribute value of an RDN, unescaped: `OU=Lincoln\, HS` is
/// `Lincoln, HS`. Handles both `\,` and hex (`\2C`) escapes.
pub fn rdn_value(rdn: &str) -> String {
    let raw = rdn.split_once('=').map(|(_, v)| v).unwrap_or(rdn);
    unescape_dn_value(raw)
}

/// Undo [`escape_dn_value`] (and RFC 4514 hex escapes).
pub fn unescape_dn_value(val: &str) -> String {
    let bytes = val.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            let hex = (i + 2 < bytes.len())
                .then(|| std::str::from_utf8(&bytes[i + 1..i + 3]).ok())
                .flatten()
                .and_then(|h| u8::from_str_radix(h, 16).ok());
            match hex {
                Some(b) => {
                    out.push(b);
                    i += 3;
                }
                None => {
                    out.push(bytes[i + 1]);
                    i += 2;
                }
            }
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// A DN folded for comparison. Attribute types and the values AD and
/// OpenLDAP use in DNs compare case-insensitively, and directories hand DNs
/// back in their own casing (`DC=Example` for a configured `dc=example`).
pub fn normalize_dn(dn: &str) -> String {
    let mut parts = Vec::new();
    let mut rest = dn;
    while !rest.is_empty() {
        let (rdn, parent) = split_rdn(rest);
        parts.push(rdn.trim().to_lowercase());
        rest = parent;
    }
    parts.join(",")
}

/// Whether two DNs name the same entry.
pub fn dn_eq(a: &str, b: &str) -> bool {
    normalize_dn(a) == normalize_dn(b)
}

/// Every OU DN from just below `base_dn` down to `ou_dn`, outermost first:
/// what has to exist, in order, before `ou_dn` can be created. A DN that is
/// not under `base_dn` yields just itself.
pub fn ou_chain(ou_dn: &str, base_dn: &str) -> Vec<String> {
    let mut chain = Vec::new();
    let mut current = ou_dn;
    while !current.is_empty() && !dn_eq(current, base_dn) {
        chain.push(current.to_string());
        current = split_rdn(current).1;
    }
    if current.is_empty() {
        return vec![ou_dn.to_string()];
    }
    chain.reverse();
    chain
}

/// Convert a slash-delimited OU path to a proper AD Distinguished Name.
///
/// For example, `/Students/Lincoln HS/09` with base DN `DC=example,DC=com`
/// becomes `OU=09,OU=Lincoln HS,OU=Students,DC=example,DC=com`.
///
/// OU component values are DN-escaped to handle special characters.
pub fn template_to_dn(ou_path: &str, base_dn: &str) -> String {
    let parts: Vec<&str> = ou_path.split('/').filter(|p| !p.is_empty()).collect();

    if parts.is_empty() {
        return base_dn.to_string();
    }

    // AD DNs are leaf-first, so reverse the path components
    let ou_components: Vec<String> = parts
        .iter()
        .rev()
        .map(|p| format!("OU={}", escape_dn_value(p)))
        .collect();
    format!("{},{}", ou_components.join(","), base_dn)
}

/// Build a user's full DN from their common name and OU DN.
///
/// The CN value is DN-escaped to handle special characters in names.
pub fn user_dn(cn: &str, ou_dn: &str) -> String {
    format!("CN={},{ou_dn}", escape_dn_value(cn))
}

/// Build a user's full DN, choosing the RDN attribute based on directory
/// schema. AD conventionally uses `CN=<display name>`; OpenLDAP/inetOrgPerson
/// uses `uid=<login>`.
pub fn user_dn_for(
    schema: chalk_core::config::AdSchemaFlavor,
    uid: &str,
    cn: &str,
    ou_dn: &str,
) -> String {
    use chalk_core::config::AdSchemaFlavor;
    match schema {
        AdSchemaFlavor::ActiveDirectory => format!("CN={},{ou_dn}", escape_dn_value(cn)),
        AdSchemaFlavor::OpenLdap => format!("uid={},{ou_dn}", escape_dn_value(uid)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_template_with_school_and_grade() {
        let result = resolve_ou_path("/Students/{school}/{grade}", "Lincoln HS", "09");
        assert_eq!(result, "/Students/Lincoln HS/09");
    }

    #[test]
    fn resolve_template_school_only() {
        let result = resolve_ou_path("/Teachers/{school}", "Lincoln HS", "");
        assert_eq!(result, "/Teachers/Lincoln HS");
    }

    #[test]
    fn resolve_template_no_placeholders() {
        let result = resolve_ou_path("/Staff", "Lincoln HS", "09");
        assert_eq!(result, "/Staff");
    }

    #[test]
    fn resolve_template_multiple_occurrences() {
        let result = resolve_ou_path("/{school}/{school}", "Test", "09");
        assert_eq!(result, "/Test/Test");
    }

    #[test]
    fn template_to_dn_single_level() {
        let dn = template_to_dn("/Students", "DC=example,DC=com");
        assert_eq!(dn, "OU=Students,DC=example,DC=com");
    }

    #[test]
    fn template_to_dn_multi_level() {
        let dn = template_to_dn("/Students/Lincoln HS/09", "DC=example,DC=com");
        assert_eq!(dn, "OU=09,OU=Lincoln HS,OU=Students,DC=example,DC=com");
    }

    #[test]
    fn template_to_dn_empty_path() {
        let dn = template_to_dn("", "DC=example,DC=com");
        assert_eq!(dn, "DC=example,DC=com");
    }

    #[test]
    fn template_to_dn_just_slash() {
        let dn = template_to_dn("/", "DC=example,DC=com");
        assert_eq!(dn, "DC=example,DC=com");
    }

    #[test]
    fn user_dn_basic() {
        let dn = user_dn("John Doe", "OU=Students,DC=example,DC=com");
        assert_eq!(dn, "CN=John Doe,OU=Students,DC=example,DC=com");
    }

    #[test]
    fn user_dn_deep_ou() {
        let dn = user_dn(
            "Jane Smith",
            "OU=09,OU=Lincoln HS,OU=Students,DC=example,DC=com",
        );
        assert_eq!(
            dn,
            "CN=Jane Smith,OU=09,OU=Lincoln HS,OU=Students,DC=example,DC=com"
        );
    }

    // --- DN escaping tests ---

    #[test]
    fn escape_dn_value_no_special_chars() {
        assert_eq!(escape_dn_value("Lincoln HS"), "Lincoln HS");
    }

    #[test]
    fn escape_dn_value_comma() {
        assert_eq!(escape_dn_value("Smith, Jr."), "Smith\\, Jr.");
    }

    #[test]
    fn escape_dn_value_plus() {
        assert_eq!(escape_dn_value("A+B"), "A\\+B");
    }

    #[test]
    fn escape_dn_value_double_quote() {
        assert_eq!(escape_dn_value(r#"He said "hi""#), r#"He said \"hi\""#);
    }

    #[test]
    fn escape_dn_value_backslash() {
        assert_eq!(escape_dn_value(r"path\to"), r"path\\to");
    }

    #[test]
    fn escape_dn_value_angle_brackets() {
        assert_eq!(escape_dn_value("<admin>"), "\\<admin\\>");
    }

    #[test]
    fn escape_dn_value_semicolon() {
        assert_eq!(escape_dn_value("a;b"), "a\\;b");
    }

    #[test]
    fn escape_dn_value_multiple_special() {
        assert_eq!(escape_dn_value("a,b+c"), "a\\,b\\+c");
    }

    /// Regression: the value was escaped here AND again by template_to_dn,
    /// so a school with a comma got an OU named with a literal backslash.
    #[test]
    fn a_school_with_a_comma_is_escaped_exactly_once_in_the_dn() {
        let path = resolve_ou_path("/Students/{school}/{grade}", "Lincoln, HS", "09");
        assert_eq!(path, "/Students/Lincoln, HS/09");
        assert_eq!(
            template_to_dn(&path, "DC=example,DC=com"),
            "OU=09,OU=Lincoln\\, HS,OU=Students,DC=example,DC=com"
        );
    }

    #[test]
    fn a_slash_in_a_value_does_not_add_an_ou_level() {
        let path = resolve_ou_path("/Students/{school}", "K-8/Middle", "");
        assert_eq!(
            template_to_dn(&path, "DC=x"),
            "OU=K-8-Middle,OU=Students,DC=x"
        );
    }

    #[test]
    fn a_missing_grade_adds_no_empty_level_and_whitespace_is_trimmed() {
        let path = resolve_ou_path("/Students/{school}/{grade}", " Lincoln HS ", "");
        assert_eq!(
            template_to_dn(&path, "DC=x"),
            "OU=Lincoln HS,OU=Students,DC=x"
        );
    }

    #[test]
    fn leading_hash_and_edge_spaces_are_escaped() {
        assert_eq!(escape_dn_value("#1 School"), "\\#1 School");
        assert_eq!(escape_dn_value(" a "), "\\ a\\ ");
        assert_eq!(escape_dn_value("a"), "a");
        for raw in ["#1 School", " a ", "x ", "#"] {
            assert_eq!(unescape_dn_value(&escape_dn_value(raw)), raw);
        }
    }

    #[test]
    fn split_rdn_honours_escaped_commas() {
        assert_eq!(
            split_rdn("CN=Doe\\, John,OU=Students,DC=x"),
            ("CN=Doe\\, John", "OU=Students,DC=x")
        );
        assert_eq!(split_rdn("CN=a\\\\,OU=b"), ("CN=a\\\\", "OU=b"));
        assert_eq!(split_rdn("DC=com"), ("DC=com", ""));
        assert_eq!(split_rdn("CN=a, OU=b"), ("CN=a", "OU=b"));
    }

    #[test]
    fn reparent_keeps_an_escaped_rdn_whole() {
        assert_eq!(
            reparent("CN=Doe\\, John,OU=Students,DC=x", "OU=Retired,DC=x"),
            "CN=Doe\\, John,OU=Retired,DC=x"
        );
    }

    #[test]
    fn rdn_value_unescapes_both_forms() {
        assert_eq!(rdn_value("OU=Lincoln\\, HS"), "Lincoln, HS");
        assert_eq!(rdn_value("OU=Lincoln\\2C HS"), "Lincoln, HS");
        assert_eq!(rdn_value("ou=plain"), "plain");
        for raw in ["a,b", "x\\y", "<q>", "p+q;r\""] {
            assert_eq!(unescape_dn_value(&escape_dn_value(raw)), raw);
        }
    }

    #[test]
    fn dn_comparison_ignores_case_and_spacing() {
        assert!(dn_eq(
            "CN=Jo,OU=Students,DC=Example,DC=com",
            "cn=jo, ou=students, dc=example, dc=com"
        ));
        assert!(!dn_eq("CN=Jo,OU=A,DC=x", "CN=Jo,OU=B,DC=x"));
    }

    #[test]
    fn ou_chain_lists_every_missing_parent_outermost_first() {
        assert_eq!(
            ou_chain(
                "OU=09,OU=Lincoln HS,OU=Students,DC=example,DC=com",
                "DC=example,DC=com"
            ),
            vec![
                "OU=Students,DC=example,DC=com".to_string(),
                "OU=Lincoln HS,OU=Students,DC=example,DC=com".to_string(),
                "OU=09,OU=Lincoln HS,OU=Students,DC=example,DC=com".to_string(),
            ]
        );
        assert_eq!(
            ou_chain("OU=Students,dc=example,dc=com", "DC=example,DC=com"),
            vec!["OU=Students,dc=example,dc=com".to_string()]
        );
        assert!(ou_chain("DC=example,DC=com", "DC=example,DC=com").is_empty());
        assert_eq!(
            ou_chain("OU=X,DC=other", "DC=example,DC=com"),
            vec!["OU=X,DC=other".to_string()]
        );
    }

    #[test]
    fn template_to_dn_escapes_special_chars() {
        let dn = template_to_dn("/Students/Lincoln, HS", "DC=example,DC=com");
        assert_eq!(dn, "OU=Lincoln\\, HS,OU=Students,DC=example,DC=com");
    }

    #[test]
    fn user_dn_escapes_cn_with_comma() {
        let dn = user_dn("Doe, John Jr.", "OU=Students,DC=example,DC=com");
        assert_eq!(dn, "CN=Doe\\, John Jr.,OU=Students,DC=example,DC=com");
    }
}
