//! SARIF 2.1.0 report renderer.
use crate::{
    model::{ScanReport, Severity},
    rules::RULES,
};
use serde_json::{Value, json};
/// Serialize a report as SARIF 2.1.0.
pub fn render(report: &ScanReport) -> Result<String, serde_json::Error> {
    let rules=RULES.iter().map(|r|json!({"id":r.id,"name":r.name,"shortDescription":{"text":r.description},"helpUri":r.help_uri})).collect::<Vec<_>>();
    let results=report.findings.iter().map(|f|json!({"ruleId":f.rule_id,"level":match f.severity{Severity::Critical|Severity::High=>"error",Severity::Medium=>"warning",Severity::Low=>"note"},"message":{"text":f.message},"locations":[{"physicalLocation":{"artifactLocation":{"uri":f.location.file.to_string_lossy().replace('\\',"/")},"region":{"startLine":f.location.line,"startColumn":f.location.column}}}],"partialFingerprints":{"primaryLocationLineHash":f.fingerprint}})).collect::<Vec<Value>>();
    serde_json::to_string_pretty(
        &json!({"$schema":"https://json.schemastore.org/sarif-2.1.0.json","version":"2.1.0","runs":[{"tool":{"driver":{"name":"cargo-buildguard","version":report.tool_version,"rules":rules}},"results":results}]}),
    )
}
