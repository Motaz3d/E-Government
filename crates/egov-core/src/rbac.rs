//! Role-based access control for operators.
//!
//! Sensitive actions fall into two classes:
//! - *citizen* actions (consent, wallet, payments, delegations, life events,
//!   notifications, TOTP) — available to any authenticated operator;
//! - *staff* actions (registry, workflow, issuance, administration) — only the
//!   roles listed in [`required_roles`] may perform them.
//!
//! [`Role::Admin`] is allowed everywhere.

use serde::{Deserialize, Serialize};

/// The role an operator holds on the platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Full platform administration, including role assignment and key rotation.
    Admin,
    /// Civil registry: register identities and bind them to operators.
    Registrar,
    /// Administrative workflow: move applications through their states.
    Officer,
    /// Credential issuance: issue/revoke certificates and register services.
    Issuer,
    /// Read-only oversight: list operators and their roles.
    Auditor,
    /// Default role for authenticated citizens acting on their own behalf.
    Citizen,
}

impl Role {
    /// Every role, in a stable order (used for validation messages and listing).
    pub const ALL: [Role; 6] = [
        Role::Admin,
        Role::Registrar,
        Role::Officer,
        Role::Issuer,
        Role::Auditor,
        Role::Citizen,
    ];

    /// Stable, lowercase wire name of the role.
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Admin => "admin",
            Role::Registrar => "registrar",
            Role::Officer => "officer",
            Role::Issuer => "issuer",
            Role::Auditor => "auditor",
            Role::Citizen => "citizen",
        }
    }

    /// Parse a wire name (case-insensitive, surrounding whitespace ignored).
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "admin" => Some(Role::Admin),
            "registrar" => Some(Role::Registrar),
            "officer" => Some(Role::Officer),
            "issuer" => Some(Role::Issuer),
            "auditor" => Some(Role::Auditor),
            "citizen" => Some(Role::Citizen),
            _ => None,
        }
    }

    /// Whether this role may perform `action`.
    pub fn allows(self, action: &str) -> bool {
        if self == Role::Admin {
            return true;
        }
        match required_roles(action) {
            Some(roles) => roles.contains(&self),
            None => true,
        }
    }
}

impl std::fmt::Display for Role {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Roles allowed to perform a staff action.
///
/// `None` means the action is a citizen action available to any authenticated
/// operator. [`Role::Admin`] is implicitly allowed for every action.
pub fn required_roles(action: &str) -> Option<&'static [Role]> {
    match action {
        "identity.register" | "identity.link" => Some(&[Role::Registrar]),
        "application.transition" => Some(&[Role::Officer]),
        "certificate.issue" | "certificate.revoke" | "service.register" => Some(&[Role::Issuer]),
        "key.rotate" | "operator.role_set" => Some(&[Role::Admin]),
        "operator.list" => Some(&[Role::Auditor]),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn role_names_round_trip() {
        for role in Role::ALL {
            assert_eq!(Role::parse(role.as_str()), Some(role));
            assert_eq!(
                Role::parse(&format!("  {}  ", role.as_str().to_uppercase())),
                Some(role)
            );
        }
        assert_eq!(Role::parse("superuser"), None);
        assert_eq!(Role::parse(""), None);
    }

    #[test]
    fn role_serializes_as_snake_case() {
        let json = serde_json::to_string(&Role::Registrar).unwrap();
        assert_eq!(json, "\"registrar\"");
        let back: Role = serde_json::from_str("\"issuer\"").unwrap();
        assert_eq!(back, Role::Issuer);
    }

    #[test]
    fn admin_is_allowed_everywhere() {
        for action in [
            "identity.register",
            "application.transition",
            "certificate.issue",
            "key.rotate",
            "operator.role_set",
            "operator.list",
            "payment.initiate",
        ] {
            assert!(Role::Admin.allows(action), "admin must be allowed {action}");
        }
    }

    #[test]
    fn citizen_is_denied_staff_actions() {
        assert!(!Role::Citizen.allows("identity.register"));
        assert!(!Role::Citizen.allows("application.transition"));
        assert!(!Role::Citizen.allows("certificate.issue"));
        assert!(!Role::Citizen.allows("key.rotate"));
        assert!(!Role::Citizen.allows("operator.role_set"));
        assert!(!Role::Citizen.allows("operator.list"));
    }

    #[test]
    fn citizen_actions_are_open_to_any_authenticated_operator() {
        for action in [
            "consent.grant",
            "wallet.disclose",
            "delegation.grant",
            "lifeevent.birth",
            "payment.initiate",
            "totp.enroll",
            "notification.send",
            "document.sign",
        ] {
            assert!(
                required_roles(action).is_none(),
                "{action} is a citizen action"
            );
            for role in Role::ALL {
                assert!(role.allows(action), "{role} must be allowed {action}");
            }
        }
    }

    #[test]
    fn staff_roles_are_scoped_to_their_domain() {
        assert!(Role::Registrar.allows("identity.register"));
        assert!(!Role::Registrar.allows("certificate.issue"));
        assert!(!Role::Registrar.allows("application.transition"));

        assert!(Role::Officer.allows("application.transition"));
        assert!(!Role::Officer.allows("identity.register"));

        assert!(Role::Issuer.allows("certificate.issue"));
        assert!(Role::Issuer.allows("certificate.revoke"));
        assert!(Role::Issuer.allows("service.register"));
        assert!(!Role::Issuer.allows("identity.register"));
    }

    #[test]
    fn auditor_sees_operators_but_cannot_mutate_them() {
        assert!(Role::Auditor.allows("operator.list"));
        assert!(!Role::Auditor.allows("operator.role_set"));
        assert!(!Role::Auditor.allows("key.rotate"));
    }
}
