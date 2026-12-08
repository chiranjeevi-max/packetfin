//! Cross-frame link placement in HTTP/2 stream containers.

use crate::fields::{self, FieldDef};
use crate::state::{AnnotationStore, RenumberMap};
use crate::tree::{Field, Node, Range, Value};

/// The position immediately before the generated request URI.
pub(super) fn request_uri_index(stream: &Field) -> usize {
    stream
        .children
        .iter()
        .position(|field| field.def.abbrev == fields::HTTP2_REQUEST_FULL_URI.abbrev)
        .unwrap_or(stream.children.len())
}

/// Place the response time and its request link before the request URI.
pub(super) fn insert_request_link(stream: &mut Field, request_in: u32, time_ns: Option<i64>) {
    let mut index = request_uri_index(stream);
    if let Some(time_ns) = time_ns {
        stream.insert_field(
            index,
            &fields::HTTP2_TIME,
            Range::new(0, 0),
            Value::RelativeTime(time_ns),
        );
        index = index.saturating_add(1);
    }
    stream.insert_field(
        index,
        &fields::HTTP2_REQUEST_IN,
        Range::new(0, 0),
        Value::Uint32(request_in),
    );
}

/// Apply the recorded links to one decoded HTTP/2 frame.
///
/// Several HTTP/2 frames can share a capture frame, so links are looked up
/// per stream. The forward link goes on the HEADERS or PUSH_PROMISE that
/// opened the header block, even if a CONTINUATION decoded its headers
/// (RFC 9113 section 6.10).
pub(crate) fn apply_replay_links(
    node: &mut Node,
    annotations: &AnnotationStore,
    file_number: u64,
    renumber: &RenumberMap,
) {
    let Some(stream) = node
        .fields
        .iter_mut()
        .find(|field| field.def.abbrev == fields::HTTP2_STREAM.abbrev)
    else {
        return;
    };
    let Some(stream_id) = stream_number(stream, &fields::HTTP2_STREAMID) else {
        return;
    };
    let links = annotations
        .http2_links(file_number, stream_id)
        .copied()
        .unwrap_or_default();
    if links.request_in != 0 && contains_field(stream, &fields::HTTP2_HEADERS_STATUS) {
        insert_request_link(stream, renumber.output(links.request_in), links.time_ns);
    } else if opens_header_block(stream) {
        // A PUSH_PROMISE records the request on the promised stream
        // (RFC 9113 section 6.6).
        let response_in =
            match stream_number(stream, &fields::HTTP2_PUSH_PROMISE_PROMISED_STREAM_ID) {
                Some(promised_stream_id) => annotations
                    .http2_links(file_number, promised_stream_id)
                    .map_or(0, |promised_links| promised_links.response_in),
                None => links.response_in,
            };
        if response_in != 0 {
            stream.insert_field(
                request_uri_index(stream),
                &fields::HTTP2_RESPONSE_IN,
                Range::new(0, 0),
                Value::Uint32(renumber.output(response_in)),
            );
        }
    }
    if links.body_reassembled_in != 0
        && let Some(data_index) = stream
            .children
            .iter()
            .position(|field| field.def.abbrev == fields::HTTP2_DATA_DATA.abbrev)
    {
        stream.insert_field(
            data_index,
            &fields::HTTP2_BODY_REASSEMBLED_IN,
            Range::new(0, 0),
            Value::Uint32(renumber.output(links.body_reassembled_in)),
        );
    }
}

/// The response status sits inside a nested header container.
fn contains_field(field: &Field, definition: &FieldDef) -> bool {
    field.def.abbrev == definition.abbrev
        || field
            .children
            .iter()
            .any(|child| contains_field(child, definition))
}

fn opens_header_block(stream: &Field) -> bool {
    stream.children.iter().any(|field| {
        field.def.abbrev == fields::HTTP2_HEADERS.abbrev
            || field.def.abbrev == fields::HTTP2_PUSH_PROMISE_HEADER.abbrev
    })
}

fn stream_number(stream: &Field, definition: &FieldDef) -> Option<u32> {
    stream
        .children
        .iter()
        .find(|field| field.def.abbrev == definition.abbrev)
        .and_then(|field| match field.value {
            Value::Uint32(number) => Some(number),
            _ => None,
        })
}
