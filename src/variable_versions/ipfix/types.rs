//! IPFIX type definitions — structs, enums, traits, and nom-derived parsing.
//!
//! This module contains all public data types for the IPFIX protocol. Declarative
//! parsing is embedded via `#[derive(Nom)]` attributes. The stateful parser
//! (`IPFixParser`) and manual parse impl blocks live in `parser.rs`.

use super::lookup::IPFixField;
use crate::template_store::TemplateStore;
use crate::variable_versions::DecodedOutputBudget;
use crate::variable_versions::PendingFlowCache;
use crate::variable_versions::enterprise_registry::EnterpriseFieldRegistry;
use crate::variable_versions::field_value::FieldValue;
use crate::variable_versions::lazy_lru::LazyLruCache;
use crate::variable_versions::metrics::CacheMetricsInner;
use crate::variable_versions::template_events::TemplateProtocol;
use crate::variable_versions::ttl::{TemplateWithTtl, TtlConfig};

use nom::bytes::complete::take;
use nom::combinator::map_res;
use nom::multi::count;
use nom_derive::{Nom, Parse};
use serde::Serialize;

use crate::variable_versions::v9::{
    Data as V9Data, OptionsData as V9OptionsData, OptionsTemplate as V9OptionsTemplate,
    Template as V9Template,
};

use std::sync::Arc;

use crate::variable_versions::TemplateId;

pub(crate) const DATA_TEMPLATE_IPFIX_ID: u16 = 2;
pub(crate) const OPTIONS_TEMPLATE_IPFIX_ID: u16 = 3;
pub type IPFixFieldPair = (IPFixField, FieldValue);
pub type IPFixFlowRecord = Vec<IPFixFieldPair>;
/// Stateful IPFIX parser with LRU template caches and optional pending flow support.
/// Supports both native IPFIX templates and V9-style templates embedded in IPFIX messages.
/// All accepted template representations share one logical Template ID namespace.
#[derive(Debug)]
pub struct IPFixParser {
    pub(crate) templates: LazyLruCache<TemplateId, TemplateWithTtl<Arc<Template>>>,
    pub(crate) v9_templates: LazyLruCache<TemplateId, TemplateWithTtl<Arc<V9Template>>>,
    pub(crate) ipfix_options_templates:
        LazyLruCache<TemplateId, TemplateWithTtl<Arc<OptionsTemplate>>>,
    pub(crate) v9_options_templates:
        LazyLruCache<TemplateId, TemplateWithTtl<Arc<V9OptionsTemplate>>>,
    pub(crate) ttl_config: Option<TtlConfig>,
    pub(crate) max_template_cache_size: usize,
    pub(crate) max_field_count: usize,
    pub(crate) max_template_total_size: usize,
    pub(crate) max_error_sample_size: usize,
    pub(crate) max_records_per_flowset: usize,
    pub(crate) decoded_output_budget: DecodedOutputBudget,
    pub(crate) enterprise_registry: Arc<EnterpriseFieldRegistry>,
    pub(crate) metrics: CacheMetricsInner,
    pub(crate) pending_flows: Option<PendingFlowCache>,
    /// Optional secondary-tier template store. See [`crate::template_store`].
    pub(crate) template_store: Option<Arc<dyn TemplateStore>>,
    /// Scope written into every store key. Empty for single-source parsers;
    /// `AutoScopedParser` overrides this per source. Held as `Arc<str>` so
    /// per-key clones are cheap refcount bumps.
    pub(crate) template_store_scope: Arc<str>,
    /// Templates restored via the secondary store during the in-flight
    /// parse. Drained after each `parse` call to fire `TemplateEvent::Restored`
    /// hooks and to drive pending-flow replay.
    pub(crate) restored_templates: Vec<(TemplateProtocol, u16)>,
    /// Set Header framing violation found while validating the in-flight
    /// message, if any. Taken by `IPFixParser::parse` to build a precise
    /// error. Mirrors the `DecodedOutputBudget::take_exceeded` pattern, since
    /// `map_res` discards the nom error we construct inside the `Parse`
    /// attribute.
    pub(crate) set_framing_error: Option<SetFramingViolation>,
}

/// A Set Header inside an IPFIX message declared a length that cannot be
/// walked past: either below the 4-octet Set Header itself, or beyond the end
/// of the Set region.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub(crate) struct SetFramingViolation {
    /// Octet offset of the offending Set Header within the Set region, i.e.
    /// relative to the end of the 16-octet Message Header.
    pub(crate) offset: usize,
    /// Length the offending Set Header declared.
    pub(crate) declared: usize,
    /// Octets actually remaining from `offset` to the end of the Set region.
    pub(crate) available: usize,
    /// Export time from the discarded message's header.
    pub(crate) export_time: u32,
    /// Sequence number from the discarded message's header.
    pub(crate) sequence_number: u32,
    /// Observation Domain ID from the discarded message's header.
    pub(crate) observation_domain_id: u32,
}

/// Where a Set Header chain broke, independent of which message carried it.
/// [`SetFramingViolation`] pairs this with the discarded message's header.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub(crate) struct SetFramingLocation {
    pub(crate) offset: usize,
    pub(crate) declared: usize,
    pub(crate) available: usize,
}

/// Largest trailing run of zero octets tolerated as inter-Set alignment
/// padding. Exporters align Sets to 4- or 8-octet boundaries, so a legitimate
/// tail is at most 7 octets; a longer zero run means the message was truncated
/// or zero-filled, which must not be mistaken for padding.
const MAX_TRAILING_PADDING: usize = 7;

/// Walks the Set Header chain across `region` and reports the first Set whose
/// declared length cannot be walked past.
///
/// Only framing is judged — Set contents are not decoded here. Running this
/// before any Set is parsed means a message rejected for bad framing commits
/// no template or pending-flow state, and gives the offending offset, which
/// `map_res` would otherwise discard. The caller pairs the location with the
/// discarded message's header, so the rejection still identifies the exporter
/// and the sequence number the lost records sat behind.
///
/// A trailing run of fewer than 4 octets cannot begin a Set, and a trailing
/// run of up to [`MAX_TRAILING_PADDING`] zero octets is alignment padding;
/// both are accepted.
///
/// Returns the octet offset where the Set chain ends, i.e. where tolerated
/// padding begins. [`walk_set_chain`] relies on that boundary rather than
/// re-deriving the padding rule, which would risk disagreeing with it and
/// stalling on a zero tail.
pub(crate) fn validate_set_framing(region: &[u8]) -> Result<usize, SetFramingLocation> {
    let mut offset = 0usize;
    loop {
        let tail = &region[offset..];
        if tail.len() < 4 {
            // Too short to begin a Set; tolerated as trailing padding.
            return Ok(offset);
        }
        let declared = usize::from(u16::from_be_bytes([tail[2], tail[3]]));
        if declared < 4 {
            // An all-zero tail is alignment padding rather than a Set. A zero
            // run followed by more data is not, so the `all` check below is
            // what keeps this from excusing a zero gap mid-message.
            if tail.len() <= MAX_TRAILING_PADDING && tail.iter().all(|&b| b == 0) {
                return Ok(offset);
            }
            return Err(SetFramingLocation {
                offset,
                declared,
                available: tail.len(),
            });
        }
        if declared > tail.len() {
            return Err(SetFramingLocation {
                offset,
                declared,
                available: tail.len(),
            });
        }
        // `declared >= 4` guarantees progress, so this terminates.
        offset += declared;
    }
}

/// Decodes each Set in a framing-validated chain, skipping any whose body
/// cannot be decoded rather than abandoning the rest of the message.
///
/// `many0` stopped at the first Set it could not parse, and the Sets behind it
/// were dropped with no indication — the half of netflow_parser#310 that the
/// framing check could not reach, because such a Set is perfectly well framed.
/// Since [`validate_set_framing`] has already proved every declared length in
/// `chain`, the next Set's offset is known even when the current one fails, so
/// the walk can step over it.
///
/// A skipped Set is recorded as [`FlowSetBody::NoTemplate`] carrying
/// [`NoTemplateReason::UndecodableBody`], which keeps the loss visible without
/// making it eligible for pending-flow replay.
pub(crate) fn walk_set_chain(chain: &[u8], parser: &mut IPFixParser) -> Vec<FlowSet> {
    let mut flow_sets = Vec::new();
    let mut rest = chain;

    while rest.len() >= 4 {
        // A message that has already blown its decoded-output budget is
        // rejected wholesale by the PostExec hook, so continuing to decode
        // Sets would be work spent on output that is about to be discarded.
        if parser.decoded_output_limit_was_exceeded() {
            break;
        }

        // Framing is validated, so `declared` is within 4..=rest.len() and the
        // split always advances.
        let declared = usize::from(u16::from_be_bytes([rest[2], rest[3]]));
        if declared < 4 || declared > rest.len() {
            break;
        }
        let (set_bytes, remainder) = rest.split_at(declared);

        match FlowSet::parse(set_bytes, parser) {
            Ok((_, flow_set)) => flow_sets.push(flow_set),
            Err(_) => flow_sets.push(undecodable_set(set_bytes, parser.max_error_sample_size)),
        }
        rest = remainder;
    }

    flow_sets
}

/// Records a well-framed Set whose body could not be decoded, keeping a
/// bounded sample of the octets for diagnosis.
fn undecodable_set(set_bytes: &[u8], max_error_sample_size: usize) -> FlowSet {
    let header_id = u16::from_be_bytes([set_bytes[0], set_bytes[1]]);
    let length = u16::from_be_bytes([set_bytes[2], set_bytes[3]]);
    let body = &set_bytes[4..];
    let limit = body.len().min(max_error_sample_size);

    FlowSet {
        header: FlowSetHeader { header_id, length },
        body: FlowSetBody::NoTemplate(NoTemplateInfo::undecodable(
            header_id,
            body[..limit].to_vec(),
            limit < body.len(),
        )),
    }
}

/// A parsed IPFIX message containing a header and a list of flowsets.
#[derive(Nom, Debug, PartialEq, Clone, Serialize)]
#[nom(
    ExtraArgs(parser: &mut IPFixParser),
    PreExec = "parser.start_decoded_output_message();",
    PostExec = "if parser.decoded_output_limit_was_exceeded() { return Err(nom::Err::Error(nom::error::Error::new(i, nom::error::ErrorKind::TooLarge))); }"
)]
pub struct IPFix {
    /// IPFix Header
    pub header: Header,
    /// Sets
    #[nom(
        PreExec = "let length = header.length.checked_sub(16).ok_or(nom::Err::Error(nom::error::Error::new(i, nom::error::ErrorKind::Verify)))?;",
        Parse = "map_res(take(length), |i| {
            // Validate the whole Set Header chain before walking it. many0
            // stops at the first Set it cannot parse and the tail is then
            // dropped silently, so a Set declaring an impossible length
            // discards every valid Data Set behind it while the message still
            // reports success. Reject that framing per RFC 7011 Section 9.1.
            //
            // Checking up front rather than at the point many0 stopped means
            // no template or pending-flow state from the message is committed
            // before the rejection, and catches a bad length anywhere in the
            // chain rather than only at the stop point. Only framing is judged:
            // a well-framed Set whose contents this parser does not decode
            // keeps its existing lenient handling, since skipping it safely is
            // a separate concern.
            //
            // map_res discards the nom error constructed here, so the precise
            // violation is stashed on the parser for IPFixParser::parse.
            match validate_set_framing(i) {
                Err(location) => {
                    parser.set_framing_error = Some(SetFramingViolation {
                        offset: location.offset,
                        declared: location.declared,
                        available: location.available,
                        export_time: header.export_time,
                        sequence_number: header.sequence_number,
                        observation_domain_id: header.observation_domain_id,
                    });
                    Err(nom::Err::Error(nom::error::Error::new(i, nom::error::ErrorKind::Verify)))
                }
                // Walk the validated chain rather than many0, which halted at
                // the first Set it could not decode and silently dropped the
                // Sets behind it. See walk_set_chain.
                Ok(chain_end) => Ok::<_, nom::Err<nom::error::Error<&[u8]>>>(
                    walk_set_chain(&i[..chain_end], parser)
                ),
            }
        })"
    )]
    pub flowsets: Vec<FlowSet>,
}

pub use crate::variable_versions::NoTemplateInfo;

/// One record of an IPFIX Template Set: a definition, or a withdrawal.
///
/// A withdrawal is a Template Record whose Field Count is 0 (RFC 7011 section
/// 8.1). It carries no fields and defines nothing, so it is kept distinct from
/// a definition rather than being a `Template` that happens to be empty.
#[non_exhaustive]
#[derive(Debug, PartialEq, Clone, Serialize)]
pub enum TemplateRecord {
    Definition(Template),
    /// Withdraws this Template ID. `2` withdraws every data Template in the
    /// Observation Domain.
    Withdrawal(u16),
}

impl TemplateRecord {
    /// The definition, if this record is one.
    pub fn definition(&self) -> Option<&Template> {
        match self {
            Self::Definition(t) => Some(t),
            _ => None,
        }
    }

    /// The withdrawn Template ID, if this record is a withdrawal.
    pub fn withdrawal(&self) -> Option<u16> {
        match self {
            Self::Withdrawal(id) => Some(*id),
            _ => None,
        }
    }
}

/// One record of an IPFIX Options Template Set. See [`TemplateRecord`].
#[non_exhaustive]
#[derive(Debug, PartialEq, Clone, Serialize)]
pub enum OptionsTemplateRecord {
    Definition(OptionsTemplate),
    /// Withdraws this Template ID. `3` withdraws every Options Template in the
    /// Observation Domain.
    Withdrawal(u16),
}

impl OptionsTemplateRecord {
    /// The definition, if this record is one.
    pub fn definition(&self) -> Option<&OptionsTemplate> {
        match self {
            Self::Definition(t) => Some(t),
            _ => None,
        }
    }

    /// The withdrawn Template ID, if this record is a withdrawal.
    pub fn withdrawal(&self) -> Option<u16> {
        match self {
            Self::Withdrawal(id) => Some(*id),
            _ => None,
        }
    }
}

/// The payload of an IPFIX flowset: template definitions, data records, options,
/// V9-style templates/data, or a placeholder when the required template is missing.
#[non_exhaustive]
#[derive(Debug, PartialEq, Clone, Serialize)]
pub enum FlowSetBody {
    /// An IPFIX Template Set: its records, in the order they appeared.
    ///
    /// Order is normative.
    /// [RFC 7011 section 8.1](https://www.rfc-editor.org/rfc/rfc7011.html#section-8.1):
    /// "the Templates and Template Withdrawals shall be interpreted as taking
    /// effect in the order in which they appear". A withdrawal followed by a
    /// definition of the same ID leaves it defined; the reverse leaves it
    /// withdrawn — so a representation that grouped them by kind would invert
    /// the meaning of a Set on re-export.
    ///
    /// Each record is explicitly one or the other, so a withdrawal can never be
    /// read as a definition.
    TemplateSet {
        records: Vec<TemplateRecord>,
    },
    /// An IPFIX Options Template Set. See [`FlowSetBody::TemplateSet`].
    OptionsTemplateSet {
        records: Vec<OptionsTemplateRecord>,
    },
    V9Template(V9Template),
    V9Templates(Vec<V9Template>),
    V9OptionsTemplate(V9OptionsTemplate),
    V9OptionsTemplates(Vec<V9OptionsTemplate>),
    Data(Data),
    OptionsData(OptionsData),
    V9Data(V9Data),
    V9OptionsData(V9OptionsData),
    NoTemplate(NoTemplateInfo),
    Empty,
}

/// IPFIX message header (RFC 7011 Section 3.1).
#[derive(Debug, PartialEq, Eq, Clone, Copy, Serialize, Nom)]
pub struct Header {
    /// Version of Flow Record format that is exported in this message. The value of this
    /// field is 0x000a for the current version, incrementing by one the version that is
    /// used in the NetFlow services export version 9
    #[nom(Value = "10")]
    pub version: u16,
    /// Total length of the IPFIX Message, which is measured in octets, including Message
    /// Header and Sets.
    pub length: u16,
    /// Time, in seconds, since 0000 Coordinated Universal Time Jan 1, 1970, at which the
    /// IPFIX Message Header leaves the Exporter.
    pub export_time: u32,
    /// Incremental sequence counter-modulo 2^32 of all IPFIX Data Records sent on this PR-SCTP
    /// stream from the current Observation Domain by the Exporting Process.
    pub sequence_number: u32,
    /// A 32-bit identifier of the Observation Domain that is locally unique to the Exporting Process.
    pub observation_domain_id: u32,
}

/// A single set within an IPFIX message, containing a header and a body.
#[derive(Debug, PartialEq, Clone, Serialize, Nom)]
#[nom(ExtraArgs(parser: &mut IPFixParser))]
pub struct FlowSet {
    pub header: FlowSetHeader,
    #[nom(
        PreExec = "let length = header.length.checked_sub(4).ok_or(nom::Err::Error(nom::error::Error::new(i, nom::error::ErrorKind::Verify)))?;",
        Parse = "map_res(take(length),
                  |i| FlowSetBody::parse(i, parser, header.header_id)
                      .map(|(_, flow_set)| flow_set))"
    )]
    pub body: FlowSetBody,
}

/// Header of an IPFIX set, identifying its type (template, options, or data) and length.
#[derive(Debug, PartialEq, Clone, Serialize, Nom)]
pub struct FlowSetHeader {
    /// Set ID value identifies the Set.
    pub header_id: u16,
    /// Total length of the Set, in octets, including the Set Header, all records, and the
    /// optional padding.
    pub length: u16,
}

/// Widths to record alongside decoded records so serialization can reproduce
/// the wire form.
///
/// Takes the declared lengths as an iterator rather than a template type, so
/// IPFIX and v9 share one implementation despite having separate
/// `TemplateField` types.
///
/// Returns an empty vector when every value's in-memory width already equals
/// its declared width and no field is variable-length — the common case, where
/// the serializer needs no extra information.
pub(crate) fn serialization_field_lengths<K, I>(
    declared_lengths: I,
    records: &[Vec<(K, FieldValue)>],
) -> Vec<u16>
where
    I: Iterator<Item = u16> + Clone,
{
    let needs_metadata = declared_lengths.clone().any(|len| len == u16::MAX)
        || records.iter().any(|record| {
            record
                .iter()
                .zip(declared_lengths.clone())
                .any(|((_, value), len)| value.byte_len() != usize::from(len))
        });

    if needs_metadata {
        declared_lengths.collect()
    } else {
        Vec::new()
    }
}

#[non_exhaustive]
/// Parsed IPFIX data records decoded using an IPFIX template.
#[derive(Debug, Clone, Serialize, Nom)]
#[nom(ExtraArgs(template: &Template))]
pub struct Data {
    #[nom(
        ErrorIf = "template.get_fields().is_empty() ",
        Parse = "{ |i| FieldParser::parse::<Template>(i, template, crate::variable_versions::config::DEFAULT_MAX_RECORDS_PER_FLOWSET) }"
    )]
    pub fields: Vec<IPFixFlowRecord>,
    #[serde(skip_serializing)]
    pub padding: Vec<u8>,
    /// Original template field lengths needed for lossless serialization.
    /// Not included in equality comparisons. Populated only when a template
    /// contains variable-length fields or a decoded value has a different
    /// in-memory width than its wire field.
    #[serde(skip_serializing)]
    #[nom(Value(serialization_field_lengths(template.get_fields().iter().map(|f| f.field_length), &fields)))]
    pub(crate) template_field_lengths: Vec<u16>,
}

impl PartialEq for Data {
    fn eq(&self, other: &Self) -> bool {
        self.fields == other.fields && self.padding == other.padding
    }
}

impl Data {
    /// Creates a new Data instance with the given fields.
    ///
    /// The resulting `Data` has no template field length metadata, so
    /// serialization via [`IPFix::to_be_bytes()`]
    /// assumes all fields use their value's natural fixed width. Use
    /// [`Data::with_template_field_lengths`] when the template contains a
    /// variable-length field or a different fixed wire width.
    pub fn new(fields: Vec<IPFixFlowRecord>) -> Self {
        Self {
            fields,
            padding: vec![],
            template_field_lengths: vec![],
        }
    }

    /// Returns `true` if this data record has variable-length field metadata.
    pub fn has_varlen_metadata(&self) -> bool {
        self.template_field_lengths.contains(&u16::MAX)
    }

    /// Creates a new Data instance with explicit template field lengths.
    ///
    /// Required for correct round-trip serialization when the template
    /// contains variable-length fields (RFC 7011, field_length == 65535) or
    /// fixed widths that differ from the decoded value's in-memory width.
    /// Each entry in `template_field_lengths` corresponds to the template
    /// field at the same index; entries with value 65535 cause an RFC 7011
    /// variable-length prefix to be emitted during serialization.
    ///
    /// # Errors
    ///
    /// Returns an error if `template_field_lengths` is non-empty and its
    /// length does not match the number of fields in the first record.
    pub fn with_template_field_lengths(
        fields: Vec<IPFixFlowRecord>,
        template_field_lengths: Vec<u16>,
    ) -> Result<Self, String> {
        if !fields.is_empty() && !template_field_lengths.is_empty() {
            let record_len = fields[0].len();
            if template_field_lengths.len() != record_len {
                return Err(format!(
                    "template_field_lengths length ({}) must match record field count ({})",
                    template_field_lengths.len(),
                    record_len,
                ));
            }
        }
        Ok(Self {
            fields,
            padding: vec![],
            template_field_lengths,
        })
    }
}

#[non_exhaustive]
/// Parsed IPFIX options data records decoded using an IPFIX options template.
#[derive(Debug, Clone, Serialize, Nom)]
#[nom(ExtraArgs(template: &OptionsTemplate))]
pub struct OptionsData {
    #[nom(
        ErrorIf = "template.get_fields().is_empty() ",
        Parse = "{ |i| FieldParser::parse::<OptionsTemplate>(i, template, crate::variable_versions::config::DEFAULT_MAX_RECORDS_PER_FLOWSET) }"
    )]
    pub fields: Vec<Vec<IPFixFieldPair>>,
    #[serde(skip_serializing)]
    pub padding: Vec<u8>,
    /// Original template field lengths needed for lossless serialization.
    /// Not included in equality comparisons. Populated only when a template
    /// contains variable-length fields or a decoded value has a different
    /// in-memory width than its wire field.
    #[serde(skip_serializing)]
    #[nom(Value(serialization_field_lengths(template.get_fields().iter().map(|f| f.field_length), &fields)))]
    pub(crate) template_field_lengths: Vec<u16>,
}

impl PartialEq for OptionsData {
    fn eq(&self, other: &Self) -> bool {
        self.fields == other.fields && self.padding == other.padding
    }
}

impl OptionsData {
    /// Creates a new OptionsData instance with the given fields.
    pub fn new(fields: Vec<Vec<IPFixFieldPair>>) -> Self {
        Self {
            fields,
            padding: vec![],
            template_field_lengths: vec![],
        }
    }

    /// Creates a new OptionsData instance with explicit template field lengths.
    ///
    /// # Errors
    ///
    /// Returns an error if `template_field_lengths` is non-empty and its
    /// length does not match the number of fields in the first record.
    pub fn with_template_field_lengths(
        fields: Vec<Vec<IPFixFieldPair>>,
        template_field_lengths: Vec<u16>,
    ) -> Result<Self, String> {
        if !fields.is_empty() && !template_field_lengths.is_empty() {
            let record_len = fields[0].len();
            if template_field_lengths.len() != record_len {
                return Err(format!(
                    "template_field_lengths length ({}) must match record field count ({})",
                    template_field_lengths.len(),
                    record_len,
                ));
            }
        }
        Ok(Self {
            fields,
            padding: vec![],
            template_field_lengths,
        })
    }
}

/// An IPFIX options template definition (RFC 7011 Section 3.4.2.2).
#[derive(Debug, Default, PartialEq, Eq, Clone, Serialize, Nom)]
pub struct OptionsTemplate {
    pub template_id: u16,
    pub field_count: u16,
    pub scope_field_count: u16,
    #[nom(
        PreExec = "let combined_count = usize::from(field_count);",
        Parse = "count(TemplateField::parse, combined_count)"
    )]
    pub fields: Vec<TemplateField>,
}

/// An IPFIX template definition (RFC 7011 Section 3.4.1) that describes data record layout.
#[derive(Debug, PartialEq, Eq, Clone, Serialize, Nom, Default)]
pub struct Template {
    pub template_id: u16,
    pub field_count: u16,
    #[nom(Count = "field_count")]
    pub fields: Vec<TemplateField>,
}

/// A single field definition within an IPFIX template, with optional enterprise number support.
#[derive(Debug, PartialEq, Eq, Clone, Serialize, Nom)]
pub struct TemplateField {
    #[nom(
        PostExec = "let (field_type_number, is_enterprise) = if field_type_number > 32767 {
                        (field_type_number & 0x7FFF, true)
                     } else { (field_type_number, false) };"
    )]
    pub field_type_number: u16,
    pub field_length: u16,
    #[nom(Cond = "is_enterprise")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enterprise_number: Option<u32>,
    #[nom(Value(IPFixField::new(field_type_number, enterprise_number)))]
    pub field_type: IPFixField,
}

/// Shared interface for IPFIX `Template` and `OptionsTemplate`, providing
/// field access and validation against parser configuration limits.
pub(crate) trait CommonTemplate {
    fn get_template_id(&self) -> u16;
    fn get_fields(&self) -> &[TemplateField];
    fn get_field_count(&self) -> u16;
    fn get_scope_field_count(&self) -> Option<u16> {
        None
    }

    fn is_valid(&self, parser: &IPFixParser) -> bool {
        self.is_valid_with_limits(parser.max_field_count, parser.max_template_total_size)
    }

    /// Validation against numeric limits, independent of parser type. Used
    /// by the secondary-store read-through path to avoid re-borrowing the
    /// whole `&IPFixParser` (which would conflict with the borrow held on
    /// `self.template_store`).
    fn is_valid_with_limits(
        &self,
        max_field_count: usize,
        max_template_total_size: usize,
    ) -> bool {
        if self.get_template_id() < 256 {
            return false;
        }

        // Check field count doesn't exceed maximum
        if usize::from(self.get_field_count()) > max_field_count {
            return false;
        }
        // RFC 7011 Section 3.4.2.2 requires at least one scope field and
        // permits every field in the Options Template to be a scope field.
        if let Some(scope_count) = self.get_scope_field_count()
            && (scope_count == 0 || scope_count > self.get_field_count())
        {
            return false;
        }
        // Check fields are not empty and no field has zero length
        // (field_length=65535 is the RFC 7011 variable-length sentinel, which is valid)
        if self.get_fields().is_empty() || self.get_fields().iter().any(|f| f.field_length == 0)
        {
            return false;
        }

        // Check total size limit (skip variable-length sentinel 65535,
        // which is an RFC 7011 marker, not an actual size)
        let total_size: usize = self
            .get_fields()
            .iter()
            .filter(|f| f.field_length != 65535)
            .fold(0, |acc, f| acc.saturating_add(usize::from(f.field_length)));
        if total_size > max_template_total_size {
            return false;
        }

        true
    }
}

impl CommonTemplate for Template {
    fn get_template_id(&self) -> u16 {
        self.template_id
    }

    fn get_fields(&self) -> &[TemplateField] {
        &self.fields
    }

    fn get_field_count(&self) -> u16 {
        self.field_count
    }
}

impl CommonTemplate for OptionsTemplate {
    fn get_template_id(&self) -> u16 {
        self.template_id
    }

    fn get_fields(&self) -> &[TemplateField] {
        &self.fields
    }

    fn get_field_count(&self) -> u16 {
        self.field_count
    }

    fn get_scope_field_count(&self) -> Option<u16> {
        Some(self.scope_field_count)
    }
}

pub(crate) struct FieldParser;

// Rust-idiomatic naming aliases (additive, non-breaking)

/// Alias for [`IPFix`] using Rust naming conventions.
pub type Ipfix = IPFix;

/// Alias for [`IPFixParser`] using Rust naming conventions.
pub type IpfixParser = IPFixParser;

/// Alias for [`IPFixFieldPair`] using Rust naming conventions.
pub type IpfixFieldPair = IPFixFieldPair;

/// Alias for [`IPFixFlowRecord`] using Rust naming conventions.
pub type IpfixFlowRecord = IPFixFlowRecord;
