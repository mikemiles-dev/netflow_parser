//! Compile-check for the snippets published in the RELEASES 2.0.0 migration guide.
use netflow_parser::variable_versions::ipfix::{FlowSetBody, Template, TemplateRecord};

#[test]
fn migration_snippets_compile() {
    let body = FlowSetBody::TemplateSet { records: vec![] };
    if let FlowSetBody::TemplateSet { records } = &body {
        let defs: Vec<&Template> = records
            .iter()
            .filter_map(TemplateRecord::definition)
            .collect();
        assert!(defs.is_empty());
        let wds: Vec<u16> = records
            .iter()
            .filter_map(TemplateRecord::withdrawal)
            .collect();
        assert!(wds.is_empty());
    }
    // The construction half of the guide: both the variant constructor and the
    // struct-variant literal must be reachable from outside the crate.
    let make: fn(Template) -> TemplateRecord = TemplateRecord::Definition;
    let _ = make;
    let built = FlowSetBody::TemplateSet {
        records: vec![TemplateRecord::Withdrawal(256)],
    };
    if let FlowSetBody::TemplateSet { records } = &built {
        assert_eq!(records[0].withdrawal(), Some(256));
    }
}
