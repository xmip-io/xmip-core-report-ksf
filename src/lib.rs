#![forbid(unsafe_code)]
//! KSF, Försvarsmakten's *Krav på IT-säkerhetsförmågor hos IT-system*,
//! version 3.1 of 2014-06-13 (FM2014-5302:1), read with Försvarsmakten's
//! rules on protective security, FFS 2025:3, decided 2025-11-14 and in
//! force since 2026-07-01 (ADR-0072, amendment 2026-12-09). Version 3.1 is
//! the latest found on 2026-12-09; it rests on rules since repealed, so
//! each requirement also cites the section of FFS 2025:3 that asks the
//! same, where one does.
//!
//! KSF sets the security functions an IT system Försvarsmakten operates or
//! accredits has at least, in 23 requirements in eight classes, each with
//! components at three levels, Grund, Utökad and Hög. Each requirement here
//! is one of the 23, named in English and cited by its identifier; which
//! level applies is the accreditation's, and outside Xmip.
//!
//! What a node shows is probed: each identity, the roles, the audit, the
//! wire, nothing sent unasked. The rest is a gap closed outside Xmip today,
//! never guessed.

use report::encryption_in_transit::EncryptionInTransit;
use report::outside::ClosedOutside;
use report::{Regulation, Requirement};
use report_exposure::{Exposure, Reach};
use report_safeguard::{
    ApprovedCryptography, Audited, Duty, Identified, Patched, Roles, SecondFactor,
};

/// KSF.
#[derive(Clone, Copy, Debug)]
pub struct Ksf;

const REQUIREMENTS: &[&dyn Requirement] = &[
    &Duty {
        name: "A secure state on failure",
        citation: "KSF 3.1, SFGK_FEL; 4 kap. 21 § FFS 2025:3",
        says: "Xmip refuses a caller whose TLS fails and one no list names (ADR-0009, \
               ADR-0063). Whether each security function of the system, and the data that \
               steers it, brings the system to a defined secure state on failure is assessed \
               over the system as a whole, outside Xmip.",
        action: "Assess how each security function of the system fails, Xmip's among them, and \
                 keep the system in a defined secure state when one does.",
    },
    &Duty {
        name: "The system's common time",
        citation: "KSF 3.1, SFGK_TID",
        says: "Xmip dates what it records by the clock of the machine its program runs on \
               (ADR-0062). Keeping every machine on the system's common and reliable time is \
               done outside Xmip.",
        action: "Keep each machine the nodes run on on the system's common time, from a source \
                 the system trusts.",
    },
    &Identified {
        citation: "KSF 3.1, SFBK_UID; 4 kap. 10 § FFS 2025:3",
    },
    &SecondFactor {
        citation: "KSF 3.1, SFBK_AUT, components 14 and 18; 4 kap. 9 § FFS 2025:3",
    },
    &Roles {
        citation: "KSF 3.1, SFBK_ÅTK; 4 kap. 9 § FFS 2025:3",
    },
    &Duty {
        name: "Access control administered securely",
        citation: "KSF 3.1, SFBK_ADM; 4 kap. 11 § FFS 2025:3",
        says: "Who holds which role on a node is said in [operate], and every change of it is \
               audited with the identity that made it (ADR-0062). Whether administering the \
               audit, daily operation and granting access are kept apart, and the identities \
               and roles reviewed, is the organization's, outside Xmip.",
        action: "Keep administering the audit, daily operation and granting roles with \
                 different people, and review each identity and role systematically.",
    },
    &Audited {
        name: "Security events recorded",
        citation: "KSF 3.1, SFSL_REG; 4 kap. 12 § FFS 2025:3",
    },
    &Audited {
        name: "Each user accountable",
        citation: "KSF 3.1, SFSL_OAV",
    },
    &Duty {
        name: "Security logs protected",
        citation: "KSF 3.1, SFSL_SKY; 4 kap. 13 § FFS 2025:3",
        says: "Each audit record carries the digest of the one before it, so a record deleted, \
               changed or reordered is found (ADR-0070); the chain shows a change and does not \
               prevent one. Keeping the audit where no one but its administrators reaches it, \
               and a copy apart, is done outside Xmip.",
        action: "Keep each node's audit where only its administrators reach it, and copy it to \
                 storage apart from the node.",
    },
    &Duty {
        name: "Security logs analyzed",
        citation: "KSF 3.1, SFSL_ANA; 4 kap. 12 § FFS 2025:3",
        says: "Every surface reads the audit and verifies its chain (ADR-0070). Analyzing the \
               audit with the system's other logs to find intrusion and misuse is done outside \
               Xmip.",
        action: "Analyze each node's audit with the system's other logs, systematically, for \
                 intrusion and misuse.",
    },
    &Duty {
        name: "Components hardened",
        citation: "KSF 3.1, SFIS_HRD; 4 kap. 21 § FFS 2025:3",
        says: "A running node listens on its one address and talks only to the far ends its \
               Locations name (ADR-0045, ADR-0067). Hardening the machines the nodes run on, \
               with only the functions the system needs, is done outside Xmip.",
        action: "Harden each machine the nodes run on, leaving only the functions and services \
                 the system needs.",
    },
    &EncryptionInTransit {
        citation: "KSF 3.1, SFIS_INT; 4 kap. 16 § FFS 2025:3",
    },
    &Duty {
        name: "What enters checked",
        citation: "KSF 3.1, SFIS_KIN; 4 kap. 5 § FFS 2025:3",
        says: "What a Receive Location takes in goes to the Streams its configuration names. \
               Whether each Stream lets only the data the system allows in pass is the \
               Stream's design, assessed outside Xmip.",
        action: "Design each Stream that takes data in to pass only what the system allows, and \
                 assess it in the system's accreditation.",
    },
    &Exposure {
        reach: Reach::Unasked,
        citation: "KSF 3.1, SFIS_KUT; 4 kap. 5 § FFS 2025:3",
    },
    &Audited {
        name: "Events available for analysis",
        citation: "KSF 3.1, SFID_DAT; 4 kap. 5 § FFS 2025:3",
    },
    &Duty {
        name: "Intrusion and misuse detected",
        citation: "KSF 3.1, SFID_ANA; 4 kap. 5 § FFS 2025:3",
        says: "Xmip audits what it does and every refused caller (ADR-0062). Detecting and \
               tracing intrusion and misuse from it and the system's other sources is done \
               outside Xmip.",
        action: "Detect and trace intrusion and misuse with the system's intrusion detection, \
                 reading each node's audit among its sources.",
    },
    &Patched {
        citation: "KSF 3.1, SFSK_UPD",
    },
    &ClosedOutside {
        name: "Software checked for integrity",
        citation: "KSF 3.1, SFSK_RIK; 4 kap. 16 § FFS 2025:3",
        says: "A Xmip release carries no signature over it as a whole, so Xmip checks no \
               installed release against one (open problem 280).",
        action: "Check each installed Xmip release against the release as it was obtained, by \
                 its digest, with the integrity checks the machines the nodes run on already \
                 make.",
    },
    &Duty {
        name: "Only approved software runs",
        citation: "KSF 3.1, SFSK_EXE; 4 kap. 15 § FFS 2025:3",
        says: "Which programs may run on the machines the nodes run on is the machines', \
               outside Xmip.",
        action: "Let only approved software run on each machine the nodes run on, Xmip's \
                 programs among it.",
    },
    &Duty {
        name: "Malicious code not spread",
        citation: "KSF 3.1, SFSK_KUT; 4 kap. 15 § FFS 2025:3",
        says: "Xmip scans nothing it sends for malicious code. Scanning what leaves the system, \
               and stopping a transfer where some is found, is done outside Xmip.",
        action: "Scan what leaves the system through each Send Location for malicious code at \
                 the system's boundary, and stop a transfer where some is found.",
    },
    &Duty {
        name: "Malicious code kept out",
        citation: "KSF 3.1, SFSK_KIN; 4 kap. 15 § FFS 2025:3",
        says: "Xmip scans nothing it receives for malicious code. Scanning what enters the \
               system is done outside Xmip.",
        action: "Scan what enters the system through each Receive Location for malicious code \
                 at the system's boundary.",
    },
    &Duty {
        name: "Compromising emanations",
        citation: "KSF 3.1, SFRS_REG; 4 kap. 19 § FFS 2025:3",
        says: "Protecting the system against compromising emanations is done by the machines, \
               the rooms and the cabling, outside Xmip.",
        action: "Protect the machines the nodes run on, and their rooms and cabling, against \
                 compromising emanations as Försvarsmakten's requirements ask.",
    },
    &ApprovedCryptography {
        citation: "KSF 3.1, SFOA_KBL; 9 kap. 6 § FFS 2025:3",
        approves: "Försvarsmakten",
    },
];

impl Regulation for Ksf {
    fn name(&self) -> &'static str {
        "KSF"
    }

    fn title(&self) -> &'static str {
        "KSF, Försvarsmakten's Krav på IT-säkerhetsförmågor hos IT-system, version 3.1, with \
         FFS 2025:3"
    }

    fn requirements(&self) -> &[&dyn Requirement] {
        REQUIREMENTS
    }
}

#[cfg(test)]
mod tests;
