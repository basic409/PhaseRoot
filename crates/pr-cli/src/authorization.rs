// SPDX-License-Identifier: GPL-2.0-only
//! Least-privilege contract: splits "ordinary features" and "protected operations" into two decision paths.
//!
//! Performs **classification only** and executes no device or resource operations:
//! - Ordinary requests follow existing Android/SELinux rules without key authorization;
//! - Protected requests require both platform allowance and complete authorization evidence;
//! - Any missing or unknown evidence results in denial with zero protected side effects.

/// Authorization evidence for a single request (`None` means unknown).
#[derive(Debug, Clone, Copy, Default)]
pub struct Evidence {
    pub identity_ok: Option<bool>,
    pub owner_approved: Option<bool>,
    pub signature_ok: Option<bool>,
    pub scope_ok: Option<bool>,
    pub current: Option<bool>,
    pub not_revoked: Option<bool>,
}

/// Classification outcome: ordinary path, denied, or evidence complete (platform still enforces resource checks).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Ordinary,
    Denied,
    ReviewComplete,
}

pub fn classify_request(protected: bool, platform_allowed: bool, evidence: Evidence) -> Decision {
    // Platform itself disallows -> deny immediately regardless of protection level or evidence.
    if !platform_allowed {
        return Decision::Denied;
    }
    if !protected {
        return Decision::Ordinary;
    }
    let required = [
        evidence.identity_ok,
        evidence.owner_approved,
        evidence.signature_ok,
        evidence.scope_ok,
        evidence.current,
        evidence.not_revoked,
    ];
    if required.iter().any(|v| *v != Some(true)) {
        return Decision::Denied;
    }
    Decision::ReviewComplete
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid() -> Evidence {
        Evidence {
            identity_ok: Some(true),
            owner_approved: Some(true),
            signature_ok: Some(true),
            scope_ok: Some(true),
            current: Some(true),
            not_revoked: Some(true),
        }
    }

    #[test]
    fn ordinary_requests_follow_platform_rules_only() {
        assert_eq!(
            classify_request(false, true, Evidence::default()),
            Decision::Ordinary
        );
        assert_eq!(classify_request(false, false, valid()), Decision::Denied);
    }

    #[test]
    fn protected_requests_need_full_evidence() {
        assert_eq!(
            classify_request(true, true, valid()),
            Decision::ReviewComplete
        );
        assert_eq!(
            classify_request(true, true, Evidence::default()),
            Decision::Denied
        );
        assert_eq!(classify_request(true, false, valid()), Decision::Denied);
    }

    #[test]
    fn any_missing_evidence_denies() {
        let cases: [fn(&mut Evidence); 6] = [
            |e| e.identity_ok = Some(false),
            |e| e.owner_approved = Some(false),
            |e| e.signature_ok = Some(false),
            |e| e.scope_ok = Some(false),
            |e| e.current = Some(false),
            |e| e.not_revoked = Some(false),
        ];
        for mutate in cases {
            let mut e = valid();
            mutate(&mut e);
            assert_eq!(classify_request(true, true, e), Decision::Denied);
        }
        // Unknown (`None`) must also be denied.
        let mut unknown = valid();
        unknown.current = None;
        assert_eq!(classify_request(true, true, unknown), Decision::Denied);
    }
}
