use report::fixture::{Composed, LOCATIONS, held_to_its_words};
use report::{Regulations, Tally};

use crate::Ksf;

/// The 23 requirements of KSF 3.1, in its order.
const IDENTIFIERS: [&str; 23] = [
    "SFGK_FEL",
    "SFGK_TID",
    "SFBK_UID",
    "SFBK_AUT",
    "SFBK_ÅTK",
    "SFBK_ADM",
    "SFSL_REG",
    "SFSL_OAV",
    "SFSL_SKY",
    "SFSL_ANA",
    "SFIS_HRD",
    "SFIS_INT",
    "SFIS_KIN",
    "SFIS_KUT",
    "SFID_DAT",
    "SFID_ANA",
    "SFSK_UPD",
    "SFSK_RIK",
    "SFSK_EXE",
    "SFSK_KUT",
    "SFSK_KIN",
    "SFRS_REG",
    "SFOA_KBL",
];

#[test]
fn it_names_each_requirement_once_cites_it_and_judges_nothing() {
    held_to_its_words(&Regulations::default().with(Box::new(Ksf)).expect("held"));
}

#[test]
fn each_of_the_23_is_one_row_in_its_order() {
    let composed = Composed::of(LOCATIONS);
    let probed = composed.probed_with(&Ksf);
    let cited: Vec<&str> = probed
        .rows()
        .map(|row| {
            row.citation
                .strip_prefix("KSF 3.1, ")
                .and_then(|rest| rest.split([',', ';']).next())
                .expect("KSF 3.1 first")
        })
        .collect();
    assert_eq!(cited, IDENTIFIERS);
}

#[test]
fn what_xmip_shows_is_evidence_and_the_rest_a_gap() {
    let composed = Composed::of(LOCATIONS);
    let probed = composed.probed_with(&Ksf);
    assert_eq!(
        probed.tally(),
        Tally {
            evidence: 6,
            gap: 17,
            not_applicable: 0,
        }
    );
}
