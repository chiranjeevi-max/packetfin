//! HTTP/2 connection state.
//!
//! Two tables carry the cross-frame state one HTTP/2 connection needs:
//!
//! * [`Http2Key`] identifies one direction of a TCP conversation. Each
//!   direction has its own HPACK dynamic table, because header compression
//!   contexts are independent per direction (RFC 7541 section 2.2), and its
//!   own flow-control windows and pending header block (RFC 9113 sections
//!   5.2 and 6.10).
//! * [`Http2Streams`] is shared by both directions of a conversation. A
//!   stream's request arrives in one direction and its response in the other,
//!   so request/response linkage and the DATA body cannot live in a
//!   direction.
//!
//! Every retained byte is reported by `state_bytes`, and every table has a
//! declared bound: [`MAX_STREAMS`] streams per conversation,
//! [`MAX_BODY_BYTES`] of reassembled DATA per stream and
//! [`MAX_BLOCK_BYTES`] of buffered header block per direction. Exceeding a
//! bound drops the oldest or largest value and reports it, so a hostile
//! capture cannot grow the tables without limit.

use std::collections::VecDeque;

use crate::capture::Timestamp;
use crate::decode::http2::hpack::{Block, DynamicTable, MAX_TABLE_SIZE};
use crate::decode::http2::{DEFAULT_MAX_FRAME_SIZE, MAX_MAX_FRAME_SIZE};
use crate::state::budget::{Budget, StateStore, StateValue};
use crate::state::{ConversationKey, SessionState};

/// Streams one conversation retains.
///
/// RFC 9113 section 6.5.2 lets an endpoint announce a concurrent-stream
/// limit; absent one, a peer may open an unbounded number. The cap keeps the
/// table bounded and evicts the least recently used stream, which only loses
/// request/response linkage for a stream that has been idle the longest.
pub(crate) const MAX_STREAMS: usize = 256;

/// Evicted stream identifiers whose unfinished bodies stay marked lost.
///
/// One marker is recorded per eviction of a stream with an incomplete body in
/// at least one direction, so a later DATA frame for that identifier cannot
/// present a suffix as the whole body. The cap bounds the queue; past it
/// [`Http2Streams::lost_overflow`] makes every new stream's bodies dropped
/// instead, which is conservative but never silently forgets a marker.
const MAX_LOST_STREAMS: usize = 64;

/// Directions whose body loss [`LostDirections`] keeps after the budget
/// evicted all of their conversation's HTTP/2 state.
const MAX_LOST_DIRECTIONS: usize = 64;

/// Both body directions of one stream, as [`Http2Stream::unfinished_mask`]
/// spells them.
const BODY_DIRECTIONS_MASK: u8 = 0b11;

/// DATA bytes reassembled for one stream body.
///
/// The reference keeps a whole body to print it on the completing frame; the
/// cap matches Packetfin's per-PDU reassembly limit so one stream cannot cost
/// more than a TCP PDU.
pub(crate) const MAX_BODY_BYTES: usize = 1024 * 1024;

/// DATA fragments whose frame and offset metadata one direction retains.
///
/// The body itself is kept whole in one buffer; only the per-fragment view
/// the completing frame prints is capped. A 1 MiB body in 4 KiB DATA frames
/// needs 256 entries, so a flood of one-octet DATA frames keeps its bytes and
/// bounds its metadata. Beyond the cap the frame and offset are dropped,
/// [`DataOutcome::truncated`] reports it on the completing frame, and the
/// body bytes still reassemble.
pub(crate) const MAX_BODY_FRAGMENTS: usize = 256;

/// Header-block bytes buffered between HEADERS and its CONTINUATION frames.
///
/// A single frame is bounded by its 24-bit length, but a CONTINUATION chain
/// can be arbitrarily long; the cap is the same 1 MiB the reassembly layer
/// uses for a non-HTTP PDU.
pub(crate) const MAX_BLOCK_BYTES: usize = 1024 * 1024;

/// SETTINGS frames one direction may have outstanding at once.
///
/// RFC 9113 section 6.5.3: a sender may rely on a SETTINGS value only after
/// the recipient acknowledges the frame, so the announced values are queued
/// until the ACK arrives (RFC 9113 section 6.5). A capture can omit the ACK,
/// so the queue is bounded and drops the oldest frame, which loses at most
/// the limits of frames the peer never acknowledged.
const MAX_OUTSTANDING_SETTINGS: usize = 8;

/// One direction of an HTTP/2 connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Http2Key {
    /// The direction-independent transport tuple.
    pub(crate) conversation: ConversationKey,
    /// Zero or one, as [`ConversationKey`] assigns it.
    pub(crate) direction: u8,
}

impl Http2Key {
    /// The opposite direction of the same conversation.
    fn peer(self) -> Self {
        Self {
            conversation: self.conversation,
            direction: 1_u8.saturating_sub(self.direction.min(1)),
        }
    }
}

/// Where a header block started and what it promises.
///
/// RFC 9113 section 6.10 lets a block span CONTINUATION frames, so the
/// promised stream identifier and the frame that carried it belong to the
/// block, not to the frame that completes it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct BlockStart {
    /// Whether this is a PUSH_PROMISE block.
    pub(crate) push: bool,
    /// The promised stream identifier of a PUSH_PROMISE block, else zero.
    pub(crate) promised: u32,
    /// Display frame number that opened the block.
    pub(crate) frame: u32,
    /// Capture frame number that opened the block.
    pub(crate) file: u32,
    /// Capture time of the frame that opened the block.
    pub(crate) time: Option<Timestamp>,
}

/// Where a header-block fragment came from.
#[derive(Clone, Copy, Debug)]
pub(crate) struct BlockOrigin {
    /// Display frame number of the fragment's frame.
    pub(crate) frame: u32,
    /// Capture frame number of the fragment's frame.
    pub(crate) file: u32,
    /// Capture time of the fragment's frame.
    pub(crate) time: Option<Timestamp>,
}

/// Which frame type carries a header-block fragment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BlockFragment {
    /// A HEADERS frame, which opens a request or response block.
    Headers,
    /// A PUSH_PROMISE frame, which opens a block for the promised stream.
    PushPromise {
        /// The promised stream identifier in the frame payload.
        promised: u32,
    },
    /// A CONTINUATION frame, which continues the open block on its stream.
    Continuation,
}

/// A header block whose END_HEADERS has not arrived.
#[derive(Debug)]
struct PendingBlock {
    stream_id: u32,
    start: BlockStart,
    bytes: Vec<u8>,
}

/// Flow-control windows for one direction.
///
/// RFC 9113 section 6.9 starts every window at 65535. The window before and
/// after each DATA or WINDOW_UPDATE is reported from the value the capture
/// *frame* started with, so the deltas of the current frame stay pending and
/// the persistent values are the frame's snapshot until the next frame.
#[derive(Debug)]
struct Windows {
    /// Capture frame the snapshot belongs to.
    file_frame: u64,
    /// Persistent connection window.
    connection: i32,
    /// Persistent per-stream windows, oldest stream first.
    ///
    /// Bounded by [`MAX_STREAMS`] like the stream table: a new stream past
    /// the bound drops the oldest window. Client and server identifiers only
    /// grow (RFC 9113 section 5.1.1), so that is the stream least likely to
    /// send again; if it does, its window restarts from the initial size.
    /// Windows of closed streams stay, because a WINDOW_UPDATE may still
    /// arrive for a stream that has sent END_STREAM (section 6.9).
    streams: Vec<(u32, i32)>,
    /// Connection window when the current frame started.
    snapshot_connection: i32,
    /// Connection bytes consumed or granted during the current frame.
    pending_connection: i32,
    /// Per-stream bytes consumed or granted during the current frame.
    pending_streams: Vec<(u32, i32)>,
    /// SETTINGS_INITIAL_WINDOW_SIZE the peer announced in this direction.
    ///
    /// RFC 9113 section 6.9.2: a stream that has no window of its own starts
    /// at this value, and a change to it adjusts every open stream window.
    initial_stream_window: i32,
}

impl Default for Windows {
    fn default() -> Self {
        Self {
            file_frame: 0,
            connection: 65535,
            streams: Vec::new(),
            snapshot_connection: 65535,
            pending_connection: 0,
            pending_streams: Vec::new(),
            initial_stream_window: 65535,
        }
    }
}

impl Windows {
    fn state_bytes(&self) -> usize {
        let entry = size_of::<(u32, i32)>();
        self.streams
            .capacity()
            .saturating_mul(entry)
            .saturating_add(self.pending_streams.capacity().saturating_mul(entry))
    }

    /// Flush the previous frame's deltas into the persistent values.
    ///
    /// The per-stream values do not change again until the next frame (a
    /// SETTINGS change adjusts them in place), so they serve as the frame's
    /// snapshot without a copy.
    fn begin_frame(&mut self, file_frame: u64) {
        if self.file_frame == file_frame && self.file_frame != 0 {
            return;
        }
        self.connection = self.connection.saturating_add(self.pending_connection);
        self.pending_connection = 0;
        // The list is kept in order of last use, so the cap drops the stream
        // idle the longest rather than a long transfer opened early.
        for (id, delta) in std::mem::take(&mut self.pending_streams) {
            let window = match self.streams.iter().position(|(stream, _)| *stream == id) {
                Some(index) => self.streams.remove(index).1,
                None => {
                    if self.streams.len() >= MAX_STREAMS {
                        self.streams.remove(0);
                    }
                    self.initial_stream_window
                }
            };
            self.streams.push((id, window.saturating_add(delta)));
        }
        self.snapshot_connection = self.connection;
        self.file_frame = file_frame;
    }

    /// The window a stream starts the current frame with.
    fn snapshot_stream(&self, stream_id: u32) -> i32 {
        self.streams
            .iter()
            .find(|(id, _)| *id == stream_id)
            .map_or(self.initial_stream_window, |(_, window)| *window)
    }

    /// Apply a SETTINGS_INITIAL_WINDOW_SIZE change to every open stream.
    ///
    /// RFC 9113 section 6.9.2: a receiver adjusts all stream windows by the
    /// difference between the new and the old initial size. The connection
    /// window is unchanged.
    fn set_initial_stream_window(&mut self, value: i32) {
        let delta = value.saturating_sub(self.initial_stream_window);
        self.initial_stream_window = value;
        for (_, window) in &mut self.streams {
            *window = window.saturating_add(delta);
        }
    }

    fn add_connection(&mut self, delta: i32) {
        self.pending_connection = self.pending_connection.saturating_add(delta);
    }

    /// Queue a change to one stream's window.
    ///
    /// A zero change (a HEADERS frame that ends the stream, an empty DATA
    /// frame, a zero WINDOW_UPDATE) moves nothing, so it queues no entry that
    /// could later displace an open stream's window from the bounded list.
    fn add_stream(&mut self, stream_id: u32, delta: i32) {
        if delta == 0 {
            return;
        }
        match self
            .pending_streams
            .iter_mut()
            .find(|(id, _)| *id == stream_id)
        {
            Some((_, pending)) => *pending = pending.saturating_add(delta),
            None => self.pending_streams.push((stream_id, delta)),
        }
    }
}

/// One SETTINGS frame whose ACK has not arrived.
///
/// RFC 9113 section 6.5.3 makes the whole frame wait for its ACK. The values
/// here bound what the peer may announce and send, so they take effect only
/// when the peer acknowledges the frame: SETTINGS_HEADER_TABLE_SIZE bounds
/// the dynamic table size of its header blocks (RFC 7541 section 6.3) and
/// SETTINGS_MAX_FRAME_SIZE bounds their payload lengths (RFC 9113 section
/// 6.5.2).
#[derive(Clone, Copy, Debug, Default)]
struct PendingSettings {
    /// SETTINGS_HEADER_TABLE_SIZE announced by this frame, if any.
    header_table_size: Option<u32>,
    /// SETTINGS_MAX_FRAME_SIZE announced by this frame, if any.
    max_frame_size: Option<u32>,
}

/// The per-direction HTTP/2 state.
#[derive(Debug)]
pub(crate) struct Http2Direction {
    table: DynamicTable,
    /// Largest dynamic table size a block received in this direction may
    /// use; `None` once eviction lost it.
    peer_table_limit: Option<usize>,
    /// Largest frame payload this direction may send; `None` once eviction
    /// lost it.
    ///
    /// SETTINGS_MAX_FRAME_SIZE announces the largest frame the sender is
    /// willing to receive (RFC 9113 section 6.5.2), so a value from the
    /// opposite direction bounds this one's frames.
    peer_max_frame_size: Option<u32>,
    /// SETTINGS frames this direction sent, oldest first, until each ACK;
    /// `None` once eviction lost which are outstanding, so no later ACK can
    /// be paired with its frame.
    pending_settings: Option<VecDeque<PendingSettings>>,
    /// SETTINGS frames dropped because the outstanding queue was full.
    ///
    /// Their values are never applied, but each still receives an ACK, so
    /// the count consumes later ACKs without growing the queue.
    discarded_settings: u32,
    /// Whether the newest SETTINGS frame was dropped instead of queued.
    last_settings_discarded: bool,
    pending: Option<PendingBlock>,
    /// Stream whose header block exceeded [`MAX_BLOCK_BYTES`], if any.
    ///
    /// The block's fragments stay suppressed until its END_HEADERS arrives;
    /// decoding any of them would fabricate table mutations or clear a lost
    /// table. Mutually exclusive with [`Self::pending`].
    discarding: Option<u32>,
    /// Frames in this direction were skipped, or the stream table holding
    /// its bodies was lost, so body byte order is unknown.
    ///
    /// A per-payload frame cap can drop DATA frames without seeing their
    /// payload; later DATA on the same or a new stream may have a missing
    /// prefix. Every body in the direction stays failed for the rest of the
    /// capture rather than presenting a body with silent holes.
    body_lost: bool,
    /// This direction stored body octets or a failed body in the
    /// conversation's [`Http2Streams`].
    ///
    /// The flag lives outside that table so it survives when the budget
    /// drops or evicts the table; see [`SessionState::http2_take_streams`].
    stored_bodies: bool,
    /// The opposite direction's bodies were lost while it was out of the
    /// store; it takes [`Self::body_lost`] from here when it starts again.
    peer_body_lost: bool,
    /// The opposite direction was evicted while this one stayed; it starts
    /// again with its state lost.
    peer_state_lost: bool,
    /// Flow-control windows; `None` once eviction lost them.
    windows: Option<Windows>,
}

impl Default for Http2Direction {
    fn default() -> Self {
        Self {
            table: DynamicTable::new(),
            peer_table_limit: Some(crate::decode::http2::hpack::DEFAULT_TABLE_SIZE),
            peer_max_frame_size: Some(DEFAULT_MAX_FRAME_SIZE),
            pending_settings: Some(VecDeque::new()),
            discarded_settings: 0,
            last_settings_discarded: false,
            pending: None,
            discarding: None,
            body_lost: false,
            stored_bodies: false,
            peer_body_lost: false,
            peer_state_lost: false,
            windows: Some(Windows::default()),
        }
    }
}

impl Http2Direction {
    /// Queue one SETTINGS frame this direction is sending.
    ///
    /// A frame beyond the cap is counted instead of queueing, so the ACK it
    /// later receives consumes no queued value and the queue never grows.
    fn push_pending_settings(&mut self) -> bool {
        let Some(pending) = &mut self.pending_settings else {
            return false;
        };
        // A frame sent after any discarded frame must also be discarded until
        // the count drains: otherwise it enters a slot freed by an earlier
        // ACK and the next ACK would pair with the wrong frame.
        if self.discarded_settings > 0 || pending.len() >= MAX_OUTSTANDING_SETTINGS {
            self.discarded_settings = self.discarded_settings.saturating_add(1);
            false
        } else {
            pending.push_back(PendingSettings::default());
            true
        }
    }

    /// Record one SETTINGS value in the newest queued frame, queueing one
    /// for a caller that recorded no frame boundary.
    fn pend_setting(&mut self, apply: impl FnOnce(&mut PendingSettings)) {
        if self.last_settings_discarded {
            return;
        }
        if self
            .pending_settings
            .as_ref()
            .is_some_and(VecDeque::is_empty)
        {
            self.push_pending_settings();
        }
        if let Some(pending) = self.pending_settings.as_mut().and_then(VecDeque::back_mut) {
            apply(pending);
        }
    }

    /// Start again without the state eviction took: the HPACK table is out
    /// of step with the peer's encoder, and the limits, windows and
    /// outstanding SETTINGS are unknown.
    fn lose_state(&mut self) {
        self.table.mark_lost();
        self.forget_limits();
        self.pending_settings = None;
        self.windows = None;
    }

    /// The peer's acknowledged SETTINGS set these limits (RFC 9113 section
    /// 6.5.3); once the peer lost which of its SETTINGS are outstanding, a
    /// later ACK may change them unseen.
    fn forget_limits(&mut self) {
        self.peer_table_limit = None;
        self.peer_max_frame_size = None;
    }

    /// Whether this direction holds a loss of `kind` for its absent peer.
    fn peer_lost(&self, kind: Lost) -> bool {
        match kind {
            Lost::Body => self.peer_body_lost,
            Lost::State => self.peer_state_lost,
        }
    }

    fn peer_lost_mut(&mut self, kind: Lost) -> &mut bool {
        match kind {
            Lost::Body => &mut self.peer_body_lost,
            Lost::State => &mut self.peer_state_lost,
        }
    }
}

impl StateValue for Http2Direction {
    fn state_bytes(&self) -> usize {
        self.table
            .state_bytes()
            .saturating_add(
                self.pending
                    .as_ref()
                    .map_or(0, |pending| pending.bytes.capacity()),
            )
            .saturating_add(self.windows.as_ref().map_or(0, Windows::state_bytes))
            .saturating_add(self.pending_settings.as_ref().map_or(0, |pending| {
                pending
                    .capacity()
                    .saturating_mul(size_of::<PendingSettings>())
            }))
    }
}

/// One DATA fragment's position in a stream body.
///
/// The octets live in the body's single buffer, not here: keeping a `Vec` per
/// fragment made a flood of one-octet DATA frames cost more metadata than
/// payload.
#[derive(Clone, Copy, Debug)]
struct BodyFragment {
    /// Display frame number of the contributing DATA frame.
    frame: u64,
    /// Capture frame number, for two-pass annotations.
    file: u64,
    /// Offset of the fragment within the body.
    offset: usize,
    /// Fragment length.
    length: usize,
}

/// One direction of a stream body assembled from its DATA frames.
///
/// Request and response bodies never share a buffer: one stream carries both
/// directions, and the completing frame prints only its own direction's body.
#[derive(Debug, Default)]
struct Body {
    /// The whole body, appended in wire order.
    bytes: Vec<u8>,
    /// Bounded fragment metadata, in wire order.
    fragments: Vec<BodyFragment>,
    /// DATA frames that carried at least one octet.
    fragment_count: usize,
    /// Body octets retained, including those past the metadata cap.
    total: usize,
    /// END_STREAM arrived for this direction.
    complete: bool,
    /// Why the body is not retained, if it is not.
    failure: Option<BodyFailure>,
    /// Fragment metadata was dropped past [`MAX_BODY_FRAGMENTS`].
    truncated: bool,
}

/// Why a stream body is not reassembled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BodyFailure {
    /// The body exceeded [`MAX_BODY_BYTES`].
    TooLarge,
    /// Earlier octets of the body never reached it, so the rest is a
    /// suffix (RFC 9113 section 6.1).
    Lost,
}

impl Body {
    /// Forget this direction's body for a new message.
    fn reset(&mut self) {
        *self = Self::default();
    }

    /// Fail this direction's body without retaining any of it.
    ///
    /// Used when an earlier part of the body is unreachable: the fragments
    /// that would arrive later are a suffix, so the completing frame must
    /// report the loss instead of assembling a truncated-looking body.
    fn mark_lost(&mut self) {
        self.failure = Some(BodyFailure::Lost);
        self.truncated = false;
        self.total = 0;
        self.fragment_count = 0;
        // Release the allocations, not just the contents: a failed body keeps
        // nothing charged to the state budget.
        self.bytes = Vec::new();
        self.fragments = Vec::new();
    }

    fn state_bytes(&self) -> usize {
        self.bytes.capacity().saturating_add(
            self.fragments
                .capacity()
                .saturating_mul(size_of::<BodyFragment>()),
        )
    }
}

/// Request/response state and the DATA bodies of one stream.
#[derive(Debug, Default)]
pub(crate) struct Http2Stream {
    id: u32,
    request_frame: u32,
    request_file: u32,
    request_time: Option<Timestamp>,
    request_uri: Option<String>,
    response_frame: u32,
    /// One body per direction, indexed by [`Http2Key::direction`].
    bodies: [Body; 2],
    /// Least-recently-used stamp for [`MAX_STREAMS`] eviction.
    touch: u64,
}

impl Http2Stream {
    /// Directions whose body was unfinished when this stream was evicted.
    ///
    /// A body with no octets and no fragments carries nothing a later frame
    /// could mistake for a whole body, so it needs no marker, unless it was
    /// already failed: [`Body::mark_lost`] empties a body whose prefix is
    /// gone, and a recreated stream evicted again must keep that loss. A
    /// completed body already reports its stream as finished.
    fn unfinished_mask(&self) -> u8 {
        let mut mask = 0_u8;
        for (index, body) in self.bodies.iter().enumerate() {
            if body.complete
                || (body.failure.is_none() && body.total == 0 && body.fragments.is_empty())
            {
                continue;
            }
            let Some(bit) = 1_u8.checked_shl(u32::try_from(index).unwrap_or(u32::MAX)) else {
                continue;
            };
            mask |= bit;
        }
        mask
    }

    /// Fail the directions whose earlier body octets are unreachable.
    fn mark_lost_bodies(&mut self, mask: u8) {
        for (index, body) in self.bodies.iter_mut().enumerate() {
            let lost = 1_u8
                .checked_shl(u32::try_from(index).unwrap_or(u32::MAX))
                .is_some_and(|bit| mask & bit != 0);
            if lost {
                body.mark_lost();
            }
        }
    }

    fn state_bytes(&self) -> usize {
        self.request_uri
            .as_ref()
            .map_or(0, |uri| uri.capacity())
            .saturating_add(self.bodies.iter().map(Body::state_bytes).sum::<usize>())
    }
}

/// Every stream of one conversation.
#[derive(Debug, Default)]
pub(crate) struct Http2Streams {
    streams: Vec<Http2Stream>,
    clock: u64,
    /// Stream identifiers evicted with an unfinished body, and the mask of
    /// directions that were unfinished. A later DATA frame for one of these
    /// identifiers must not present a suffix as the whole body.
    lost_streams: VecDeque<(u32, u8)>,
    /// More streams were lost than [`MAX_LOST_STREAMS`] can name.
    ///
    /// Forgetting the oldest marker would let its stream complete from a
    /// suffix, so the whole conversation turns conservative instead: every
    /// newly created stream starts with both bodies dropped. Only a reset of
    /// this value (the conversation's state is released) clears it. The flag
    /// is stored inline, so it adds no allocation to charge.
    lost_overflow: bool,
}

impl StateValue for Http2Streams {
    fn state_bytes(&self) -> usize {
        self.streams
            .capacity()
            .saturating_mul(size_of::<Http2Stream>())
            .saturating_add(
                self.streams
                    .iter()
                    .map(Http2Stream::state_bytes)
                    .sum::<usize>(),
            )
            .saturating_add(
                self.lost_streams
                    .capacity()
                    .saturating_mul(size_of::<(u32, u8)>()),
            )
            .saturating_add(size_of::<bool>())
    }
}

impl Http2Streams {
    /// Whether the table holds an unfinished body of `direction`, or a
    /// marker that one was lost.
    fn holds_bodies(&self, direction: u8) -> bool {
        let bit = if direction & 1 == 0 { 0b01 } else { 0b10 };
        self.lost_overflow
            || self.lost_streams.iter().any(|&(_, mask)| mask & bit != 0)
            || self
                .streams
                .iter()
                .any(|stream| stream.unfinished_mask() & bit != 0)
    }

    fn find(&mut self, stream_id: u32) -> Option<&mut Http2Stream> {
        self.clock = self.clock.saturating_add(1);
        let clock = self.clock;
        let stream = self
            .streams
            .iter_mut()
            .find(|stream| stream.id == stream_id)?;
        stream.touch = clock;
        Some(stream)
    }

    /// Find or create a stream, evicting the least recently used one when the
    /// table is full.
    fn find_or_insert(&mut self, stream_id: u32) -> (Option<&mut Http2Stream>, bool) {
        self.clock = self.clock.saturating_add(1);
        let clock = self.clock;
        let mut evicted = false;
        if !self.streams.iter().any(|stream| stream.id == stream_id)
            && self.streams.len() >= MAX_STREAMS
            && let Some(index) = self
                .streams
                .iter()
                .enumerate()
                .min_by_key(|(_, stream)| stream.touch)
                .map(|(index, _)| index)
        {
            let lost = self.streams.swap_remove(index);
            self.record_lost(lost.id, lost.unfinished_mask());
            evicted = true;
        }
        let position = self
            .streams
            .iter()
            .position(|stream| stream.id == stream_id);
        if let Some(position) = position {
            if let Some(stream) = self.streams.get_mut(position) {
                stream.touch = clock;
                return (Some(stream), evicted);
            }
            return (None, evicted);
        }
        // A recreated stream inherits the loss its evicted predecessor left
        // behind; without the marker its next DATA frame would present a
        // suffix as a whole body.
        let lost = if self.lost_overflow {
            BODY_DIRECTIONS_MASK
        } else {
            self.take_lost(stream_id)
        };
        self.streams.push(Http2Stream {
            id: stream_id,
            touch: clock,
            ..Http2Stream::default()
        });
        if let Some(stream) = self.streams.last_mut() {
            stream.mark_lost_bodies(lost);
        }
        (self.streams.last_mut(), evicted)
    }

    /// Remember that an evicted stream's body octets are unreachable.
    fn record_lost(&mut self, stream_id: u32, mask: u8) {
        if mask == 0 || self.lost_overflow {
            return;
        }
        if let Some((_, existing)) = self
            .lost_streams
            .iter_mut()
            .find(|(id, _)| *id == stream_id)
        {
            *existing |= mask;
            return;
        }
        if self.lost_streams.len() >= MAX_LOST_STREAMS {
            // Naming another stream would mean forgetting an older marker,
            // and that stream could then complete from a suffix. Fail every
            // new stream instead.
            self.lost_streams.clear();
            self.lost_streams.shrink_to_fit();
            self.lost_overflow = true;
            return;
        }
        self.lost_streams.push_back((stream_id, mask));
    }

    /// Remove and return the lost mask recorded for `stream_id`.
    fn take_lost(&mut self, stream_id: u32) -> u8 {
        let Some(position) = self
            .lost_streams
            .iter()
            .position(|(id, _)| *id == stream_id)
        else {
            return 0;
        };
        self.lost_streams
            .remove(position)
            .map_or(0, |(_, mask)| mask)
    }
}

/// One DATA frame's per-frame inputs.
///
/// `flow_length` is the whole frame payload, including the Pad Length and
/// Padding fields, which RFC 9113 section 6.1 includes in flow control;
/// `data` is only the reassembled body octets.
pub(crate) struct Http2Data<'a> {
    /// Stream the DATA frame belongs to.
    pub(crate) stream_id: u32,
    /// Unpadded body octets.
    pub(crate) data: &'a [u8],
    /// Whole frame payload length, padding included.
    pub(crate) flow_length: usize,
    /// END_STREAM arrived on this frame.
    pub(crate) end_stream: bool,
    /// Display frame number of the DATA frame.
    pub(crate) frame: u64,
    /// Capture frame number of the DATA frame.
    pub(crate) file: u64,
}

/// What one header fragment did to the connection.
#[derive(Debug)]
pub(crate) struct FragmentResult {
    /// The decoded block, present when END_HEADERS arrived.
    pub(crate) block: Option<Block>,
    /// A CONTINUATION arrived on a stream that had no open block.
    pub(crate) unexpected: bool,
    /// The buffered block exceeded [`MAX_BLOCK_BYTES`] and was dropped.
    pub(crate) overflow: bool,
    /// The frame and promise the completed block started with.
    pub(crate) start: Option<BlockStart>,
}

/// One DATA frame's effect on the stream.
#[derive(Debug)]
pub(crate) struct DataOutcome {
    /// The connection and stream windows around this frame's bytes, unless
    /// eviction lost them.
    pub(crate) windows: Option<WindowChange>,
    /// The body fragments to show on the completing frame.
    pub(crate) fragments: Vec<BodyFragmentView>,
    /// DATA frames that carried at least one octet.
    pub(crate) fragment_count: usize,
    /// Reassembled body bytes when this frame ended the stream.
    pub(crate) data: Option<Vec<u8>>,
    /// Total body octets retained.
    pub(crate) total: usize,
    /// Why the body is not reassembled, if it is not.
    pub(crate) failure: Option<BodyFailure>,
    /// Fragment metadata was dropped past [`MAX_BODY_FRAGMENTS`].
    pub(crate) truncated: bool,
    /// A stream was evicted to make room for this one.
    pub(crate) evicted: bool,
}

/// Flow-control windows before and after one DATA frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct WindowChange {
    /// Connection window before this frame's bytes.
    pub(crate) connection_before: i32,
    /// Connection window after this frame's bytes.
    pub(crate) connection_after: i32,
    /// Stream window before this frame's bytes.
    pub(crate) stream_before: i32,
    /// Stream window after this frame's bytes.
    pub(crate) stream_after: i32,
}

/// One body fragment as the field tree shows it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct BodyFragmentView {
    /// Display frame number.
    pub(crate) frame: u64,
    /// Capture frame number, for two-pass annotations.
    pub(crate) file: u64,
    /// Offset within the reassembled body.
    pub(crate) offset: usize,
    /// Fragment length.
    pub(crate) length: usize,
}

/// The request a response stream answered.
#[derive(Clone, Debug)]
pub(crate) struct Http2RequestInfo {
    /// Display frame number of the request HEADERS.
    pub(crate) frame: u32,
    /// Capture frame number of the request HEADERS.
    pub(crate) file: u32,
    /// Capture time of the request HEADERS.
    pub(crate) time: Option<Timestamp>,
}

/// What an evicted HTTP/2 direction can no longer show.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Lost {
    /// The prefix of a body in progress (RFC 9113 section 6.1).
    Body,
    /// The direction's own state: its HPACK table (RFC 7541 section 2.2),
    /// the limits and flow-control windows its peer set (RFC 9113 sections
    /// 6.5.2 and 6.9), and which of its SETTINGS await an ACK.
    State,
}

/// Losses of directions evicted with no HTTP/2 state of their conversation
/// left to carry them.
///
/// The budget can evict every HTTP/2 entry, so a loss held only by evicted
/// entries would vanish with them: a later DATA frame could complete a body
/// from its suffix, and a direction started again would decode with an
/// empty table and default limits as if its connection had just opened. An
/// evicted loss moves to a stored direction of the same conversation; with
/// none stored it is kept here, outside the budget, in a fixed number of
/// slots per [`Lost`] kind. When they run out, the record forgets the keys
/// it holds and notes how many TCP handshakes had completed. From then on, a
/// direction that starts with neither direction of its conversation stored
/// takes that loss, unless its connection completed its handshake after the
/// overflow: the handshake cleared what the tuple held, and the record has
/// kept every loss since. That is conservative but never forgets a loss.
#[derive(Debug, Default)]
pub(super) struct LostDirections {
    bodies: LostKeys,
    states: LostKeys,
    /// TCP handshakes completed so far, saturating.
    handshakes: u32,
}

impl LostDirections {
    fn keys(&self, lost: Lost) -> &LostKeys {
        match lost {
            Lost::Body => &self.bodies,
            Lost::State => &self.states,
        }
    }

    fn keys_mut(&mut self, lost: Lost) -> &mut LostKeys {
        match lost {
            Lost::Body => &mut self.bodies,
            Lost::State => &mut self.states,
        }
    }

    fn record(&mut self, lost: Lost, key: Http2Key) {
        let handshakes = self.handshakes;
        self.keys_mut(lost).record(key, handshakes);
    }

    /// Whether `key` lost `lost`. The record moves to the caller unless
    /// `keep`: a direction that will not be stored leaves it for its next
    /// start.
    fn claim(&mut self, lost: Lost, key: Http2Key, keep: bool) -> bool {
        self.keys_mut(lost).claim(key, keep)
    }

    /// Whether the record may have forgotten a `lost` of a conversation
    /// whose connection completed handshake number `opened`, or with no
    /// stored handshake.
    fn may_have_forgotten(&self, lost: Lost, opened: Option<u32>) -> bool {
        self.keys(lost).may_have_forgotten(opened)
    }

    #[cfg(test)]
    fn contains(&self, lost: Lost, key: Http2Key) -> bool {
        self.keys(lost).keys.contains(&key)
    }

    #[cfg(test)]
    fn overflowed(&self, lost: Lost) -> bool {
        self.keys(lost).overflowed_at.is_some()
    }

    /// The number of a handshake completing now.
    pub(super) fn handshakes(&self) -> u32 {
        self.handshakes
    }

    /// A new connection on `conversation` completed its handshake, so
    /// nothing of an earlier connection continues in it.
    fn open(&mut self, conversation: ConversationKey) {
        self.bodies.forget(conversation);
        self.states.forget(conversation);
        self.handshakes = self.handshakes.saturating_add(1);
    }
}

/// One [`Lost`] kind of [`LostDirections`].
#[derive(Debug, Default)]
struct LostKeys {
    keys: VecDeque<Http2Key>,
    /// The handshake count when the slots last ran out.
    overflowed_at: Option<u32>,
}

impl LostKeys {
    fn record(&mut self, key: Http2Key, handshakes: u32) {
        if self.keys.contains(&key) {
            return;
        }
        if self.keys.len() >= MAX_LOST_DIRECTIONS {
            self.keys = VecDeque::new();
            self.overflowed_at = Some(handshakes);
        }
        self.keys.push_back(key);
    }

    /// A saturated handshake count can no longer order an overflow after a
    /// handshake.
    fn may_have_forgotten(&self, opened: Option<u32>) -> bool {
        self.overflowed_at
            .is_some_and(|at| at == u32::MAX || opened.is_none_or(|handshake| handshake < at))
    }

    fn claim(&mut self, key: Http2Key, keep: bool) -> bool {
        if keep {
            return self.keys.contains(&key);
        }
        let Some(index) = self.keys.iter().position(|&lost| lost == key) else {
            return false;
        };
        self.keys.remove(index);
        true
    }

    fn forget(&mut self, conversation: ConversationKey) {
        self.keys.retain(|key| key.conversation != conversation);
    }
}

/// Take one direction's state, or start it from what remains of its
/// conversation: the loss `lost` or its peer kept for it, and the bodies
/// `streams`, its stream table, still holds for it; see
/// [`SessionState::http2_take_direction`]. A caller that has taken the table
/// out of the store passes it here, since the store no longer shows it.
/// `opened` is [`SessionState::tcp_opened`] for the conversation.
fn take_direction(
    http2: &mut StateStore<Http2Direction>,
    budget: &mut Budget,
    lost: &mut LostDirections,
    key: Http2Key,
    streams: Option<&Http2Streams>,
    opened: Option<u32>,
) -> Http2Direction {
    match http2.take_with(budget, &key) {
        Some(direction) => direction,
        None => start_direction(http2, lost, key, streams, opened, budget.suspended()),
    }
}

/// Start `key` from what remains of its conversation; see
/// [`take_direction`]. The losses it takes stay recorded while `keep`, for
/// a direction that will not be stored.
fn start_direction(
    http2: &StateStore<Http2Direction>,
    lost: &mut LostDirections,
    key: Http2Key,
    streams: Option<&Http2Streams>,
    opened: Option<u32>,
    keep: bool,
) -> Http2Direction {
    let peer = http2.peek(&key.peer());
    // With its peer absent, this direction also takes the peer's recorded
    // loss, which a later overflow of the record would otherwise forget.
    // If the record forgot keys, either direction may have lost it.
    let mut claim = |kind: Lost| {
        let recorded = lost.claim(kind, key, keep);
        match peer {
            Some(peer) => (recorded || peer.peer_lost(kind), false),
            None => {
                let forgotten = lost.may_have_forgotten(kind, opened);
                (
                    recorded || forgotten,
                    lost.claim(kind, key.peer(), keep) || forgotten,
                )
            }
        }
    };
    let (body_lost, peer_body_lost) = claim(Lost::Body);
    let (state_lost, peer_state_lost) = claim(Lost::State);
    let mut direction = Http2Direction {
        body_lost,
        stored_bodies: streams.is_some_and(|streams| streams.holds_bodies(key.direction)),
        peer_body_lost,
        peer_state_lost,
        ..Http2Direction::default()
    };
    if state_lost {
        direction.lose_state();
    }
    if peer_state_lost || peer.is_some_and(|peer| peer.pending_settings.is_none()) {
        direction.forget_limits();
    }
    direction
}

impl SessionState {
    /// Take a conversation's stream table, or start an empty one.
    ///
    /// The budget drops a table that alone outgrows it and may evict one to
    /// make room for other state. Every unfinished body in it then lost its
    /// prefix (RFC 9113 section 6.1 orders a stream's DATA octets), and the
    /// lost markers went with it, so each direction that stored bodies there
    /// fails its later bodies through [`Http2Direction::body_lost`]. That
    /// also fails streams opened after the loss; a per-direction identifier
    /// watermark (RFC 9113 section 5.1.1) could spare them if it matters.
    fn http2_take_streams(&mut self, conversation: ConversationKey) -> Http2Streams {
        if let Some(streams) = self
            .http2_streams
            .take_with(&mut self.budget, &conversation)
        {
            return streams;
        }
        for direction in 0..=1 {
            let key = Http2Key {
                conversation,
                direction,
            };
            if let Some(mut state) = self.http2.take_with(&mut self.budget, &key) {
                state.body_lost |= state.stored_bodies;
                self.http2_put_direction(key, state);
            }
        }
        Http2Streams::default()
    }

    /// Take one direction's state, or start it.
    ///
    /// The shared order can evict a direction while its conversation's
    /// stream table stays, and the [`Http2Direction::stored_bodies`] marker
    /// goes with the direction. A started direction therefore takes the
    /// marker from the bodies the table still holds for it, so losing the
    /// table later still fails them.
    fn http2_take_direction(&mut self, key: Http2Key) -> Http2Direction {
        let opened = self.tcp_opened(key.conversation);
        let Self {
            http2,
            http2_streams,
            http2_lost,
            budget,
            ..
        } = self;
        take_direction(
            http2,
            budget,
            http2_lost,
            key,
            http2_streams.peek(&key.conversation),
            opened,
        )
    }

    /// Store a direction; if the budget cannot keep it, the body loss it
    /// carries is handed on as for an eviction.
    fn http2_put_direction(&mut self, key: Http2Key, direction: Http2Direction) {
        if let Err(direction) = self.put_or_return(key, direction)
            && self.http2_retains()
        {
            self.http2_direction_lost(key, &direction);
        }
    }

    /// Store a stream table; if the budget cannot keep it, its unfinished
    /// bodies are lost as for an eviction.
    fn http2_put_streams(&mut self, conversation: ConversationKey, streams: Http2Streams) {
        if let Err(streams) = self.put_or_return(conversation, streams)
            && self.http2_retains()
        {
            self.http2_streams_lost(conversation, &streams);
        }
    }

    /// Whether a value the budget did not keep was lost, rather than kept
    /// out by a zero limit or a suspended state, which retain nothing on
    /// purpose.
    fn http2_retains(&self) -> bool {
        self.budget.limit() > 0 && !self.budget.suspended()
    }

    /// Evict the direction stamped `stamp` for the budget, handing on the
    /// body loss it carries.
    pub(super) fn http2_evict_direction(&mut self, stamp: u64) {
        if let Some((key, direction)) = self.http2.take_stamped(&mut self.budget, stamp) {
            self.http2_direction_lost(key, &direction);
        }
    }

    /// Evict the stream table stamped `stamp` for the budget; each
    /// direction it held unfinished or lost bodies for has lost their
    /// prefix.
    pub(super) fn http2_evict_streams(&mut self, stamp: u64) {
        if let Some((conversation, streams)) =
            self.http2_streams.take_stamped(&mut self.budget, stamp)
        {
            self.http2_streams_lost(conversation, &streams);
        }
    }

    /// The direction `key` left the store: its state is lost, and so are
    /// the losses it carried.
    fn http2_direction_lost(&mut self, key: Http2Key, direction: &Http2Direction) {
        self.http2_keep_loss(Lost::State, key);
        if direction.peer_state_lost {
            self.http2_keep_loss(Lost::State, key.peer());
        }
        if direction.body_lost {
            self.http2_keep_loss(Lost::Body, key);
        }
        if direction.peer_body_lost {
            self.http2_keep_loss(Lost::Body, key.peer());
        }
    }

    fn http2_streams_lost(&mut self, conversation: ConversationKey, streams: &Http2Streams) {
        for direction in 0..=1 {
            if streams.holds_bodies(direction) {
                self.http2_keep_loss(
                    Lost::Body,
                    Http2Key {
                        conversation,
                        direction,
                    },
                );
            }
        }
    }

    /// End the HTTP/2 state of a connection a SYN ended.
    ///
    /// A new connection has its own preface, HPACK contexts and streams
    /// (RFC 9113 section 3.4, RFC 7541 section 2.2), so nothing kept for the
    /// old one may decode its frames. A late or duplicate SYN can end a
    /// connection that goes on, though, so the state of each direction and
    /// every body it held unfinished or lost stay lost in
    /// [`LostDirections`] until the handshake of a new connection confirms
    /// it; see [`Self::http2_open_connection`].
    pub(super) fn http2_end_connection(&mut self, conversation: ConversationKey) {
        let streams = self
            .http2_streams
            .take_for_conversation(&mut self.budget, &conversation);
        let directions = [0, 1].map(|direction| {
            let key = Http2Key {
                conversation,
                direction,
            };
            (
                key,
                self.http2.take_for_conversation(&mut self.budget, &key),
            )
        });
        if let Some(streams) = streams {
            self.http2_streams_lost(conversation, &streams);
        }
        for (key, direction) in directions {
            if let Some(direction) = direction {
                self.http2_direction_lost(key, &direction);
            }
        }
    }

    /// Forget the losses of a conversation whose new connection completed
    /// its handshake: nothing of the old connection continues.
    pub(super) fn http2_open_connection(&mut self, conversation: ConversationKey) {
        self.http2_lost.open(conversation);
    }

    /// Keep `key`'s loss of `kind` in what remains of its conversation:
    /// the direction itself, its peer, or [`LostDirections`].
    ///
    /// A stored direction that lost its state already started again
    /// without it, from the record or its peer, so only a body loss
    /// changes it.
    fn http2_keep_loss(&mut self, kind: Lost, key: Http2Key) {
        if let Some(direction) = self.http2.peek_mut(&key) {
            if kind == Lost::Body {
                direction.body_lost = true;
            }
        } else if let Some(peer) = self.http2.peek_mut(&key.peer()) {
            *peer.peer_lost_mut(kind) = true;
            if kind == Lost::State {
                peer.forget_limits();
            }
        } else {
            self.http2_lost.record(kind, key);
        }
    }

    /// Whether either direction of a conversation has HTTP/2 state.
    ///
    /// Only the client sends the connection preface, so the server's first
    /// frame has no preface of its own; the conversation's existing state is
    /// what claims that direction.
    pub(crate) fn http2_known(&self, conversation: ConversationKey) -> bool {
        if self.budget.suspended() {
            return false;
        }
        self.http2.contains_key(&Http2Key {
            conversation,
            direction: 0,
        }) || self.http2.contains_key(&Http2Key {
            conversation,
            direction: 1,
        })
    }

    /// Mark a conversation as HTTP/2 when its preface is decoded.
    ///
    /// The preface clears no body loss. A retransmitted or replayed first
    /// segment carries the same octets after a later loss, so only a
    /// completed TCP handshake marks where a connection starts.
    pub(crate) fn http2_mark(&mut self, key: Http2Key) {
        if self.budget.suspended() || self.http2.contains_key(&key) {
            return;
        }
        let direction = self.http2_take_direction(key);
        self.http2_put_direction(key, direction);
    }

    /// Buffer one header-block fragment and decode the block at END_HEADERS.
    ///
    /// A block that never reaches END_HEADERS is dropped with the direction's
    /// state. A CONTINUATION on a stream with no open block (or whose open
    /// block belongs to another stream) is a connection error: the fragment
    /// keeps its raw fields but is not decoded, because decoding it would
    /// invent table mutations the peer never applied. A block that exceeded
    /// [`MAX_BLOCK_BYTES`] sets [`Http2Direction::discarding`], and its
    /// fragments stay suppressed until its own END_HEADERS arrives. A
    /// CONTINUATION inherits the open block's kind and promised stream
    /// identifier, so a fragmented PUSH_PROMISE stays a PUSH_PROMISE through
    /// its last frame (RFC 9113 section 6.10).
    pub(crate) fn http2_fragment(
        &mut self,
        key: Http2Key,
        stream_id: u32,
        fragment_kind: BlockFragment,
        origin: BlockOrigin,
        fragment: &[u8],
        end_headers: bool,
    ) -> FragmentResult {
        let mut direction = self.http2_take_direction(key);
        let mut unexpected = false;
        let mut overflow = false;
        // A block already exceeded the bound, so none of its fragments may
        // reach the decoder. Only its own END_HEADERS continuation closes the
        // discarded block; any other frame is a connection error and must
        // leave the marker, and the lost table, in place (RFC 7541 2.2).
        if let Some(discarding) = direction.discarding {
            match fragment_kind {
                BlockFragment::Continuation if stream_id == discarding => {
                    if end_headers {
                        direction.discarding = None;
                    }
                }
                _ => unexpected = true,
            }
            self.http2_put_direction(key, direction);
            return FragmentResult {
                block: None,
                unexpected,
                overflow,
                start: None,
            };
        }
        match fragment_kind {
            // RFC 9113 section 6.10 requires CONTINUATION on the same stream;
            // a fragment without a matching open block is a connection error.
            // Without a start and a table context the fragment cannot be
            // decoded, and marking the table lost records that the missing
            // block's mutations are unknown (RFC 7541 section 2.2).
            BlockFragment::Continuation => {
                let open = direction
                    .pending
                    .as_ref()
                    .is_some_and(|pending| pending.stream_id == stream_id);
                if !open {
                    direction.pending = None;
                    direction.table.mark_lost();
                    self.http2_put_direction(key, direction);
                    return FragmentResult {
                        block: None,
                        unexpected: true,
                        overflow: false,
                        start: None,
                    };
                }
            }
            // A new block cannot start before the open one ends.
            BlockFragment::Headers | BlockFragment::PushPromise { .. } => {
                if direction.pending.take().is_some() {
                    // Marked before the replacement block decodes below, so
                    // its dynamic references cannot resolve stale entries.
                    direction.table.mark_lost();
                    unexpected = true;
                }
            }
        }
        let started = match fragment_kind {
            BlockFragment::Headers => BlockStart {
                push: false,
                promised: 0,
                frame: origin.frame,
                file: origin.file,
                time: origin.time,
            },
            BlockFragment::PushPromise { promised } => BlockStart {
                push: true,
                promised,
                frame: origin.frame,
                file: origin.file,
                time: origin.time,
            },
            BlockFragment::Continuation => direction
                .pending
                .as_ref()
                .map(|pending| pending.start)
                .unwrap_or(BlockStart {
                    push: false,
                    promised: 0,
                    frame: origin.frame,
                    file: origin.file,
                    time: origin.time,
                }),
        };
        let mut block = None;
        let mut start = None;
        if end_headers {
            // Check the bound before extending the buffer, so a fragment that
            // would overflow the block never allocates the oversized copy.
            let bytes = match direction.pending.take() {
                Some(pending) => match pending.bytes.len().checked_add(fragment.len()) {
                    Some(total) if total <= MAX_BLOCK_BYTES => {
                        let mut bytes = pending.bytes;
                        bytes.extend_from_slice(fragment);
                        Some(bytes)
                    }
                    _ => None,
                },
                None => (fragment.len() <= MAX_BLOCK_BYTES).then(|| fragment.to_vec()),
            };
            match bytes {
                Some(bytes) => {
                    block = Some(crate::decode::http2::hpack::decode_block(
                        &bytes,
                        &mut direction.table,
                        direction.peer_table_limit.unwrap_or(MAX_TABLE_SIZE),
                    ));
                    start = Some(started);
                }
                None => overflow = true,
            }
        } else {
            let exceeds = fragment.len() > MAX_BLOCK_BYTES
                || direction.pending.as_ref().is_some_and(|pending| {
                    pending
                        .bytes
                        .len()
                        .checked_add(fragment.len())
                        .is_none_or(|total| total > MAX_BLOCK_BYTES)
                });
            if exceeds {
                // The rest of the block is discarded with the same stream's
                // END_HEADERS; its mutations never reach the decoder.
                direction.pending = None;
                direction.discarding = Some(stream_id);
                overflow = true;
            } else if let Some(pending) = direction.pending.as_mut() {
                pending.bytes.extend_from_slice(fragment);
            } else {
                direction.pending = Some(PendingBlock {
                    stream_id,
                    start: started,
                    bytes: fragment.to_vec(),
                });
            }
        }
        if overflow {
            // A block was dropped, so its table mutations never reached the
            // decoder; later dynamic references cannot be trusted.
            direction.table.mark_lost();
        }
        self.http2_put_direction(key, direction);
        FragmentResult {
            block,
            unexpected,
            overflow,
            start,
        }
    }

    /// Note that this direction is sending one SETTINGS frame.
    ///
    /// RFC 9113 section 6.5.3: a SETTINGS value is not relied on until the
    /// recipient acknowledges the frame, so each frame takes one slot in the
    /// bounded outstanding queue until [`Self::http2_settings_ack`] matches
    /// it.
    pub(crate) fn http2_settings_frame(&mut self, key: Http2Key) {
        let mut direction = self.http2_take_direction(key);
        direction.last_settings_discarded = !direction.push_pending_settings();
        self.http2_put_direction(key, direction);
    }

    /// Mark a direction's HPACK table out of step after a skipped frame.
    ///
    /// A blocked HEADERS, PUSH_PROMISE or CONTINUATION payload may have
    /// carried table mutations, so later dynamic references cannot be
    /// resolved (RFC 7541 section 2.2). A pending block is dropped with it.
    pub(crate) fn http2_mark_table_lost(&mut self, key: Http2Key) {
        let mut direction = self.http2_take_direction(key);
        direction.table.mark_lost();
        direction.pending = None;
        self.http2_put_direction(key, direction);
    }

    /// Abandon a direction's open header block after its frames were lost.
    ///
    /// A skipped or unreadable frame inside a block means the block's table
    /// mutations never reached this decoder, so the buffered block is dropped
    /// and the table marked lost (RFC 7541 section 2.2). Returns whether a
    /// block was open; a direction with neither an open block nor a
    /// discarding marker is returned unchanged.
    pub(crate) fn http2_interrupt_pending(&mut self, key: Http2Key) -> bool {
        let mut direction = self.http2_take_direction(key);
        if direction.pending.is_none() && direction.discarding.is_none() {
            self.http2_put_direction(key, direction);
            return false;
        }
        direction.pending = None;
        direction.discarding = None;
        direction.table.mark_lost();
        self.http2_put_direction(key, direction);
        true
    }

    /// Fail every body in one direction after frames were skipped.
    ///
    /// RFC 9113 section 6.1 makes DATA byte order part of the stream body;
    /// skipping frames means any later body may be missing a prefix. The
    /// direction is marked permanently failed and its buffered bodies are
    /// released, so a later END_STREAM reports an incomplete body instead of
    /// assembling the visible fragments as if they were contiguous.
    pub(crate) fn http2_abandon_bodies(&mut self, key: Http2Key) {
        let mut direction = self.http2_take_direction(key);
        direction.body_lost = true;
        self.http2_put_direction(key, direction);
        let mut streams = self.http2_take_streams(key.conversation);
        for stream in &mut streams.streams {
            let Some(body) = stream.bodies.get_mut(usize::from(key.direction & 1)) else {
                continue;
            };
            body.mark_lost();
        }
        self.http2_put_streams(key.conversation, streams);
    }

    /// Fail one stream's body in one direction after its DATA frame was cut.
    ///
    /// The cut octets never reach the body (RFC 9113 section 6.1), so the
    /// rest of that body is a suffix. Other streams' bodies stay intact.
    pub(crate) fn http2_abandon_stream_body(&mut self, key: Http2Key, stream_id: u32) {
        let mut streams = self.http2_take_streams(key.conversation);
        // The failed body is stored state too: losing the table must not
        // let the stream's later DATA complete from a suffix.
        let opened = self.tcp_opened(key.conversation);
        let mut direction = take_direction(
            &mut self.http2,
            &mut self.budget,
            &mut self.http2_lost,
            key,
            Some(&streams),
            opened,
        );
        direction.stored_bodies = true;
        self.http2_put_direction(key, direction);
        if let (Some(stream), _) = streams.find_or_insert(stream_id)
            && let Some(body) = stream.bodies.get_mut(usize::from(key.direction & 1))
        {
            body.mark_lost();
        }
        self.http2_put_streams(key.conversation, streams);
    }

    /// Apply the values of the acknowledged SETTINGS frame.
    ///
    /// RFC 9113 section 6.5: a recipient acknowledges a SETTINGS frame with
    /// an empty frame carrying the ACK flag. The ACK arrives in `key`'s
    /// direction, so it acknowledges the oldest frame the opposite direction
    /// sent, and the acknowledged SETTINGS_HEADER_TABLE_SIZE (RFC 7541
    /// section 6.3) and SETTINGS_MAX_FRAME_SIZE (RFC 9113 section 6.5.2)
    /// then bound the blocks and frames this direction sends.
    pub(crate) fn http2_settings_ack(&mut self, key: Http2Key) {
        let peer = key.peer();
        let Some(mut settings) = self.http2.take_with(&mut self.budget, &peer) else {
            return;
        };
        let acknowledged = settings
            .pending_settings
            .as_mut()
            .and_then(VecDeque::pop_front);
        if acknowledged.is_none() && settings.discarded_settings > 0 {
            // RFC 9113 section 6.5: this ACK acknowledges a frame whose
            // values were dropped past the queue cap, so it consumes the
            // count and applies nothing.
            settings.discarded_settings = settings.discarded_settings.saturating_sub(1);
        }
        self.http2_put_direction(peer, settings);
        let Some(acknowledged) = acknowledged else {
            return;
        };
        if acknowledged.header_table_size.is_none() && acknowledged.max_frame_size.is_none() {
            return;
        }
        let mut direction = self.http2_take_direction(key);
        if let Some(value) = acknowledged.header_table_size {
            let limit = usize::try_from(value)
                .unwrap_or(MAX_TABLE_SIZE)
                .min(MAX_TABLE_SIZE);
            if limit < direction.table.capacity() {
                // RFC 9113 section 4.3.1: only a maximum below the table's
                // current size makes the encoder evict, and then its next
                // header block must begin with a dynamic table size update
                // before any field may resolve a dynamic index. A table the
                // encoder already shrank below the new maximum owes nothing.
                direction.table.require_size_update();
            }
            direction.peer_table_limit = Some(limit);
        }
        if let Some(value) = acknowledged.max_frame_size
            && (DEFAULT_MAX_FRAME_SIZE..=MAX_MAX_FRAME_SIZE).contains(&value)
        {
            direction.peer_max_frame_size = Some(value);
        }
        self.http2_put_direction(key, direction);
    }

    /// Record one SETTINGS value.
    ///
    /// The values that change how later frames behave belong to the peer's
    /// sends, so they are applied to the *opposite* direction:
    /// SETTINGS_HEADER_TABLE_SIZE bounds the size update that encoder may
    /// send (RFC 7541 section 6.3), SETTINGS_MAX_FRAME_SIZE bounds the frames
    /// it may send (RFC 9113 section 6.5.2), and
    /// SETTINGS_INITIAL_WINDOW_SIZE sets the initial stream window of the
    /// data it sends (RFC 9113 section 6.9.2). The header table size stays
    /// queued until the frame is acknowledged (RFC 9113 section 6.5.3).
    pub(crate) fn http2_settings(&mut self, key: Http2Key, id: u16, value: u32) {
        let peer = key.peer();
        match id {
            1 => {
                let capped = u32::try_from(
                    usize::try_from(value)
                        .unwrap_or(MAX_TABLE_SIZE)
                        .min(MAX_TABLE_SIZE),
                )
                .unwrap_or(u32::MAX);
                let mut direction = self.http2_take_direction(key);
                direction.pend_setting(|pending| pending.header_table_size = Some(capped));
                self.http2_put_direction(key, direction);
            }
            4 => {
                let mut direction = self.http2_take_direction(peer);
                if let Some(windows) = &mut direction.windows {
                    windows.set_initial_stream_window(i32::try_from(value).unwrap_or(i32::MAX));
                }
                self.http2_put_direction(peer, direction);
            }
            5 => {
                // RFC 9113 section 6.5.2: a value outside 16384..=16777215 is
                // a connection error, so it is kept but not applied by the
                // ACK.
                let mut direction = self.http2_take_direction(key);
                direction.pend_setting(|pending| pending.max_frame_size = Some(value));
                self.http2_put_direction(key, direction);
            }
            _ => {}
        }
    }

    /// The largest frame payload the direction `key` may send.
    ///
    /// This is the acknowledged SETTINGS_MAX_FRAME_SIZE announced by the
    /// opposite direction, or the 16384 default before any (RFC 9113 section
    /// 6.5.2). Once eviction lost it, only the largest value a setting may
    /// take bounds the frames.
    pub(crate) fn http2_peer_max_frame_size(&mut self, key: Http2Key) -> u32 {
        let limit = match self.http2.get_with(&mut self.budget, &key) {
            Some(direction) => direction.peer_max_frame_size,
            None => {
                let opened = self.tcp_opened(key.conversation);
                start_direction(&self.http2, &mut self.http2_lost, key, None, opened, true)
                    .peer_max_frame_size
            }
        };
        limit.unwrap_or(MAX_MAX_FRAME_SIZE)
    }

    /// Account one DATA frame and retain its body fragment.
    pub(crate) fn http2_data(&mut self, key: Http2Key, input: Http2Data<'_>) -> DataOutcome {
        let Http2Data {
            stream_id,
            data,
            flow_length,
            end_stream,
            frame,
            file,
        } = input;
        // Taken first, so a lost table has failed this direction's bodies
        // before `body_lost` is read below.
        let mut streams = self.http2_take_streams(key.conversation);
        let opened = self.tcp_opened(key.conversation);
        let mut direction = take_direction(
            &mut self.http2,
            &mut self.budget,
            &mut self.http2_lost,
            key,
            Some(&streams),
            opened,
        );
        let windows = direction.windows.as_mut().map(|windows| {
            windows.begin_frame(file);
            let connection_before = windows.snapshot_connection;
            let stream_before = windows.snapshot_stream(stream_id);
            let length = i32::try_from(flow_length).unwrap_or(i32::MAX);
            // RFC 9113 section 6.9.1: sending DATA consumes the sender's
            // connection and stream windows, and section 6.1 charges the
            // entire frame payload, padding included, so the persistent
            // deltas debit.
            windows.add_connection(-length);
            windows.add_stream(stream_id, -length);
            WindowChange {
                connection_before,
                connection_after: connection_before.saturating_sub(length),
                stream_before,
                stream_after: stream_before.saturating_sub(length),
            }
        });
        let body_lost = direction.body_lost;
        direction.stored_bodies |= !data.is_empty();
        self.http2_put_direction(key, direction);

        let (stream, evicted) = streams.find_or_insert(stream_id);
        let mut outcome = DataOutcome {
            windows,
            fragments: Vec::new(),
            fragment_count: 0,
            data: None,
            total: 0,
            failure: None,
            truncated: false,
            evicted,
        };
        if let Some(stream) = stream
            && let Some(body) = stream.bodies.get_mut(usize::from(key.direction & 1))
        {
            if body.complete {
                body.reset();
            }
            if body_lost {
                body.mark_lost();
            }
            if body.failure.is_none() {
                let offset = body.total;
                let next = offset.saturating_add(data.len());
                if next > MAX_BODY_BYTES {
                    body.failure = Some(BodyFailure::TooLarge);
                    body.fragments.clear();
                    body.bytes.clear();
                    body.bytes.shrink_to_fit();
                    body.total = 0;
                } else {
                    body.total = next;
                    body.bytes.extend_from_slice(data);
                    if !data.is_empty() {
                        body.fragment_count = body.fragment_count.saturating_add(1);
                        if body.fragments.len() < MAX_BODY_FRAGMENTS {
                            body.fragments.push(BodyFragment {
                                frame,
                                file,
                                offset,
                                length: data.len(),
                            });
                        } else {
                            body.truncated = true;
                        }
                    }
                }
            }
            outcome.total = body.total;
            outcome.failure = body.failure;
            outcome.fragment_count = body.fragment_count;
            outcome.truncated = body.truncated;
            if end_stream {
                body.complete = true;
                if body.failure.is_none() {
                    // The views are built once, on the frame that prints
                    // them; a partial frame only appends its bytes.
                    outcome.fragments = body
                        .fragments
                        .iter()
                        .map(|fragment| BodyFragmentView {
                            frame: fragment.frame,
                            file: fragment.file,
                            offset: fragment.offset,
                            length: fragment.length,
                        })
                        .collect();
                    outcome.data = Some(std::mem::take(&mut body.bytes));
                }
            }
        }
        self.http2_put_streams(key.conversation, streams);
        outcome
    }

    /// Account one WINDOW_UPDATE and return the window before and after,
    /// unless eviction lost the window.
    ///
    /// RFC 9113 section 6.9: a WINDOW_UPDATE sent by one endpoint grants send
    /// credit to its peer, so the increment belongs to the opposite
    /// direction's windows.
    pub(crate) fn http2_window_update(
        &mut self,
        key: Http2Key,
        stream_id: u32,
        increment: u32,
        file: u64,
    ) -> Option<(i32, i32)> {
        let peer = key.peer();
        let mut direction = self.http2_take_direction(peer);
        let change = direction.windows.as_mut().map(|windows| {
            windows.begin_frame(file);
            let delta = i32::try_from(increment).unwrap_or(i32::MAX);
            if stream_id == 0 {
                windows.add_connection(delta);
                let before = windows.snapshot_connection;
                (before, before.saturating_add(delta))
            } else {
                windows.add_stream(stream_id, delta);
                let before = windows.snapshot_stream(stream_id);
                (before, before.saturating_add(delta))
            }
        });
        self.http2_put_direction(peer, direction);
        change
    }

    /// Record the request a stream carries.
    pub(crate) fn http2_record_request(
        &mut self,
        conversation: ConversationKey,
        stream_id: u32,
        frame: u32,
        file: u32,
        time: Option<Timestamp>,
        uri: Option<String>,
    ) {
        let mut streams = self.http2_take_streams(conversation);
        let (stream, _) = streams.find_or_insert(stream_id);
        if let Some(stream) = stream {
            stream.request_frame = frame;
            stream.request_file = file;
            stream.request_time = time;
            stream.request_uri = uri;
        }
        self.http2_put_streams(conversation, streams);
    }

    /// Record the first response frame of a stream and return its request.
    pub(crate) fn http2_record_response(
        &mut self,
        conversation: ConversationKey,
        stream_id: u32,
        frame: u32,
    ) -> Option<Http2RequestInfo> {
        let mut streams = self.http2_take_streams(conversation);
        let (stream, _) = streams.find_or_insert(stream_id);
        let info = stream.as_ref().and_then(|stream| {
            if stream.request_frame == 0 {
                return None;
            }
            Some(Http2RequestInfo {
                frame: stream.request_frame,
                file: stream.request_file,
                time: stream.request_time,
            })
        });
        if let Some(stream) = stream {
            stream.response_frame = frame;
        }
        self.http2_put_streams(conversation, streams);
        info
    }

    /// Release a reset stream's bodies in both directions.
    ///
    /// RFC 9113 section 6.4: RST_STREAM ends the stream at once, so no later
    /// DATA can complete either body. The request linkage stays for frames
    /// that still name the stream, and the HPACK tables are connection state
    /// a stream reset does not touch.
    pub(crate) fn http2_reset_stream(&mut self, conversation: ConversationKey, stream_id: u32) {
        let Some(mut streams) = self
            .http2_streams
            .take_with(&mut self.budget, &conversation)
        else {
            return;
        };
        if let Some(stream) = streams.find(stream_id) {
            for body in &mut stream.bodies {
                // DATA the peer sent before it saw the reset can still arrive
                // (RFC 9113 section 6.4); it would end an unfinished body as a
                // suffix, so the body fails and its bytes are freed.
                if body.fragment_count > 0 {
                    body.mark_lost();
                }
            }
        }
        self.http2_put_streams(conversation, streams);
    }

    /// The request URI associated with a stream, for response frames.
    pub(crate) fn http2_stream_uri(
        &mut self,
        conversation: ConversationKey,
        stream_id: u32,
    ) -> Option<String> {
        let mut streams = self.http2_take_streams(conversation);
        let uri = streams
            .find(stream_id)
            .and_then(|stream| stream.request_uri.clone());
        self.http2_put_streams(conversation, streams);
        uri
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::decode::http2::hpack::Stop;

    /// One conversation and the two directions' keys.
    fn keys() -> (Http2Key, Http2Key) {
        let (conversation, _) = ConversationKey::ipv4([192, 0, 2, 1], 40_000, [192, 0, 2, 2], 8080);
        (
            Http2Key {
                conversation,
                direction: 0,
            },
            Http2Key {
                conversation,
                direction: 1,
            },
        )
    }

    #[test]
    fn fragment_views_are_built_only_when_the_body_completes() {
        let mut state = SessionState::new(64 * 1024 * 1024);
        let (client, _) = keys();
        let outcome = state.http2_data(client, data_input(b"a", 1, false, 1));
        assert!(
            outcome.fragments.is_empty(),
            "a partial frame emits no fragment views"
        );
    }

    #[test]
    fn body_fragment_metadata_is_bounded_and_the_body_survives() {
        let mut state = SessionState::new(64 * 1024 * 1024);
        let (client, _) = keys();
        let frames = 300_usize;
        let mut last = None;
        for index in 0..frames {
            let end = index + 1 == frames;
            last = Some(state.http2_data(
                client,
                data_input(b"x", 1, end, u64::try_from(index).unwrap_or(0) + 1),
            ));
        }
        let outcome = last.unwrap_or_else(|| unreachable!("one outcome"));
        let body = outcome
            .data
            .unwrap_or_else(|| unreachable!("the body is retained whole"));
        assert_eq!(body.len(), frames, "every DATA octet survives");
        assert!(
            outcome.fragments.len() <= 256,
            "fragment metadata is bounded, got {}",
            outcome.fragments.len()
        );
        assert_eq!(outcome.fragments.len(), 256);
    }

    #[test]
    fn request_and_response_bodies_stay_separate() {
        let mut state = SessionState::new(64 * 1024 * 1024);
        let (client, server) = keys();
        let _ = state.http2_data(client, data_input(b"A", 1, false, 1));
        let _ = state.http2_data(server, data_input(b"B", 1, false, 2));
        let request = state.http2_data(client, data_input(b"C", 1, true, 3));
        let response = state.http2_data(server, data_input(b"D", 1, true, 4));
        assert_eq!(request.data.as_deref(), Some(b"AC".as_slice()));
        assert_eq!(response.data.as_deref(), Some(b"BD".as_slice()));
    }

    #[test]
    fn data_debits_the_persistent_window() {
        let mut state = SessionState::new(64 * 1024 * 1024);
        let (client, _) = keys();
        let first = state.http2_data(client, data_input(b"a", 1, false, 1));
        assert_eq!(
            first.windows,
            Some(window_change((65535, 65534), (65535, 65534)))
        );
        let second = state.http2_data(client, data_input(b"b", 1, false, 2));
        assert_eq!(
            second.windows,
            Some(window_change((65534, 65533), (65534, 65533)))
        );
    }

    #[test]
    fn a_window_update_credits_the_peer_direction() {
        let mut state = SessionState::new(64 * 1024 * 1024);
        let (client, server) = keys();
        assert_eq!(
            state.http2_window_update(client, 0, 100, 1),
            Some((65535, 65635))
        );
        let data = state.http2_data(server, data_input(b"a", 1, false, 2));
        assert_eq!(
            data.windows.map(|windows| windows.connection_before),
            Some(65635)
        );
    }

    #[test]
    fn initial_window_size_changes_the_peer_stream_windows() {
        let mut state = SessionState::new(64 * 1024 * 1024);
        let (client, server) = keys();
        state.http2_settings(client, 4, 1000);
        let data = state.http2_data(server, data_input(b"a", 1, false, 1));
        assert_eq!(
            data.windows.map(|windows| windows.stream_before),
            Some(1000)
        );
        state.http2_settings(client, 4, 900);
        let next = state.http2_data(server, data_input(b"b", 1, false, 2));
        // The one octet already sent came out of the new 900 window.
        assert_eq!(
            next.windows
                .map(|windows| (windows.stream_before, windows.stream_after)),
            Some((899, 898))
        );
    }

    #[test]
    fn a_tiny_fragment_flood_charges_bounded_state() {
        let mut state = SessionState::new(64 * 1024 * 1024);
        let (client, _) = keys();
        for index in 0..4096_u64 {
            let _ = state.http2_data(client, data_input(b"x", 1, false, index + 1));
        }
        assert!(
            state.used() < 64 * 1024,
            "fragment metadata is charged to the ledger, used {}",
            state.used()
        );
    }

    /// A header-block origin for the state tests.
    fn origin(frame: u32) -> BlockOrigin {
        BlockOrigin {
            frame,
            file: frame,
            time: None,
        }
    }

    /// The connection and stream windows before and after one frame.
    fn window_change(connection: (i32, i32), stream: (i32, i32)) -> WindowChange {
        WindowChange {
            connection_before: connection.0,
            connection_after: connection.1,
            stream_before: stream.0,
            stream_after: stream.1,
        }
    }

    /// Inputs for one DATA frame on stream 1.
    fn data_input(data: &[u8], flow_length: usize, end_stream: bool, frame: u64) -> Http2Data<'_> {
        Http2Data {
            stream_id: 1,
            data,
            flow_length,
            end_stream,
            frame,
            file: frame,
        }
    }

    #[test]
    fn a_padded_data_frame_debits_the_full_payload() {
        let mut state = SessionState::new(64 * 1024 * 1024);
        let (client, _) = keys();
        // One Pad Length octet, five body octets and three padding octets:
        // RFC 9113 section 6.1 charges all nine octets to flow control while
        // the body keeps only the five unpadded octets.
        let outcome = state.http2_data(client, data_input(b"hello", 9, true, 1));
        assert_eq!(
            outcome.windows,
            Some(window_change((65535, 65526), (65535, 65526)))
        );
        assert_eq!(outcome.data.as_deref(), Some(b"hello".as_slice()));
    }

    #[test]
    fn window_state_charges_each_buffer_by_its_capacity() {
        let windows = Windows {
            streams: Vec::with_capacity(8),
            pending_streams: Vec::with_capacity(2),
            ..Windows::default()
        };
        let entry = size_of::<(u32, i32)>();
        assert_eq!(
            windows.state_bytes(),
            windows
                .streams
                .capacity()
                .saturating_add(windows.pending_streams.capacity())
                .saturating_mul(entry)
        );
        assert_ne!(
            windows.state_bytes(),
            windows
                .streams
                .capacity()
                .saturating_mul(entry)
                .saturating_mul(2),
            "the pending capacity is charged separately"
        );
    }

    #[test]
    fn an_oversized_frame_is_measured_against_the_acknowledged_limit() {
        let mut state = SessionState::new(64 * 1024 * 1024);
        let (client, server) = keys();
        assert_eq!(
            state.http2_peer_max_frame_size(client),
            DEFAULT_MAX_FRAME_SIZE
        );
        // SETTINGS from the server bound the frames the client sends, but
        // RFC 9113 section 6.5.3 keeps the raise pending until the ACK: a
        // 20000-octet client frame is still measured against 16384.
        state.http2_settings_frame(server);
        state.http2_settings(server, 5, 32_768);
        assert_eq!(
            state.http2_peer_max_frame_size(client),
            DEFAULT_MAX_FRAME_SIZE
        );
        state.http2_settings_ack(client);
        assert_eq!(state.http2_peer_max_frame_size(client), 32_768);
        // The server lowers the limit again; the client's in-flight frames
        // stay measured against 32768 until the lowering is acknowledged.
        state.http2_settings_frame(server);
        state.http2_settings(server, 5, 16_384);
        assert_eq!(state.http2_peer_max_frame_size(client), 32_768);
        state.http2_settings_ack(client);
        assert_eq!(state.http2_peer_max_frame_size(client), 16_384);
        // A value outside 16384..=16777215 is a connection error and never
        // changes the limit (RFC 9113 section 6.5.2).
        state.http2_settings_frame(server);
        state.http2_settings(server, 5, 1_000);
        state.http2_settings_ack(client);
        assert_eq!(state.http2_peer_max_frame_size(client), 16_384);
        // The reverse direction keeps the default.
        assert_eq!(
            state.http2_peer_max_frame_size(server),
            DEFAULT_MAX_FRAME_SIZE
        );
    }

    #[test]
    fn an_abandoned_block_cannot_resolve_a_stale_dynamic_entry() {
        let mut state = SessionState::new(64 * 1024 * 1024);
        let (client, _) = keys();
        // A completed block inserts one entry at dynamic index 62.
        let inserted = state.http2_fragment(
            client,
            1,
            BlockFragment::Headers,
            origin(1),
            &[0x40, 0x01, b'a', 0x01, b'1'],
            true,
        );
        assert_eq!(
            inserted.block.as_ref().map(|block| block.stop),
            Some(Stop::Complete)
        );
        assert_eq!(
            inserted.block.as_ref().map(|block| block.header_count),
            Some(1)
        );
        // A block that never reaches END_HEADERS would insert a second entry
        // and shift the first one; it is abandoned by the next HEADERS.
        let buffered = state.http2_fragment(
            client,
            1,
            BlockFragment::Headers,
            origin(2),
            &[0x40, 0x01, b'b', 0x01, b'2'],
            false,
        );
        assert!(buffered.block.is_none());
        // Indexing entry 62 would resolve the stale first entry if the
        // abandoned block had not marked the table lost.
        let replacement =
            state.http2_fragment(client, 3, BlockFragment::Headers, origin(3), &[0xbe], true);
        assert!(replacement.unexpected, "the open block was abandoned");
        assert_eq!(
            replacement.block.as_ref().map(|block| block.stop),
            Some(Stop::Desynchronized),
            "the replacement must not resolve a stale entry"
        );
    }

    #[test]
    fn an_orphan_continuation_is_not_decoded_into_the_table() {
        let mut state = SessionState::new(64 * 1024 * 1024);
        let (client, _) = keys();
        // [0x82] is a static-indexed :method GET, so decoding it alone would
        // fabricate a header field for a block that never started.
        let orphan = state.http2_fragment(
            client,
            1,
            BlockFragment::Continuation,
            origin(1),
            &[0x82],
            true,
        );
        assert!(orphan.unexpected, "the fragment has no open block");
        assert!(orphan.block.is_none(), "the fragment is not decoded");
        // A block open on another stream is equally unusable: the fragment
        // belongs to a block that never reached this decoder.
        let open =
            state.http2_fragment(client, 1, BlockFragment::Headers, origin(2), &[0x82], false);
        assert!(!open.unexpected);
        let wrong_stream = state.http2_fragment(
            client,
            3,
            BlockFragment::Continuation,
            origin(3),
            &[0x86],
            true,
        );
        assert!(wrong_stream.unexpected);
        assert!(wrong_stream.block.is_none());
        // The missing blocks' mutations are unknown, so a later dynamic index
        // reports the lost table instead of resolving a stale entry.
        let indexed =
            state.http2_fragment(client, 5, BlockFragment::Headers, origin(4), &[0xbe], true);
        assert_eq!(
            indexed.block.map(|block| block.stop),
            Some(Stop::Desynchronized)
        );
    }

    #[test]
    fn a_discarded_block_waits_for_its_own_end_headers() {
        let mut state = SessionState::new(64 * 1024 * 1024);
        let (client, _) = keys();
        // The block starts mid-literal and is filled past the 1 MiB bound one
        // frame-sized fragment at a time.
        let mut fragment = vec![0x40, 0x01, b'a', 0x7f];
        fragment.resize(64 * 1024, 0x41);
        let first = state.http2_fragment(
            client,
            1,
            BlockFragment::Headers,
            origin(1),
            &fragment,
            false,
        );
        assert!(first.block.is_none());
        let mut overflowed = false;
        for index in 0..(MAX_BLOCK_BYTES / fragment.len()).saturating_add(1) {
            let frame = u32::try_from(index).unwrap_or(0).saturating_add(2);
            let result = state.http2_fragment(
                client,
                1,
                BlockFragment::Continuation,
                origin(frame),
                &fragment,
                false,
            );
            if result.overflow {
                overflowed = true;
                assert!(!result.unexpected, "the block's own fragment continues it");
                break;
            }
        }
        assert!(overflowed, "the block exceeds the bound");
        // A size update to zero followed by an insertion would clear the lost
        // table and fabricate an entry if it reached the decoder.
        let suppressed = state.http2_fragment(
            client,
            1,
            BlockFragment::Continuation,
            origin(30),
            &[0x20, 0x40, 0x01, b'b', 0x01, b'2'],
            false,
        );
        assert!(!suppressed.unexpected);
        assert!(suppressed.block.is_none());
        // A wrong-stream END_HEADERS is a connection error; it must not
        // release the marker or decode its fragment.
        let wrong_stream = state.http2_fragment(
            client,
            3,
            BlockFragment::Continuation,
            origin(31),
            &[0x82],
            true,
        );
        assert!(wrong_stream.unexpected);
        assert!(wrong_stream.block.is_none());
        // An interleaved HEADERS stays suppressed too.
        let interleaved =
            state.http2_fragment(client, 5, BlockFragment::Headers, origin(32), &[0x82], true);
        assert!(interleaved.unexpected);
        assert!(interleaved.block.is_none());
        // The marker survived the wrong-stream END_HEADERS and the interleaved
        // HEADERS: another frame is still rejected rather than decoded.
        let repeated =
            state.http2_fragment(client, 5, BlockFragment::Headers, origin(33), &[0x82], true);
        assert!(repeated.unexpected);
        assert!(repeated.block.is_none());
        // Only the discarded block's own END_HEADERS releases the marker.
        let closing = state.http2_fragment(
            client,
            1,
            BlockFragment::Continuation,
            origin(34),
            &[],
            true,
        );
        assert!(!closing.unexpected);
        assert!(closing.block.is_none());
        // A dynamic index still reports the table lost: neither the size
        // update nor the insertion above reached it.
        let indexed =
            state.http2_fragment(client, 7, BlockFragment::Headers, origin(35), &[0xbe], true);
        assert_eq!(
            indexed.block.map(|block| block.stop),
            Some(Stop::Desynchronized)
        );
        let next =
            state.http2_fragment(client, 9, BlockFragment::Headers, origin(36), &[0x82], true);
        assert_eq!(next.block.map(|block| block.stop), Some(Stop::Complete));
    }

    #[test]
    fn a_header_table_size_reduction_waits_for_the_ack() {
        let mut state = SessionState::new(64 * 1024 * 1024);
        let (client, server) = keys();
        // The server announces that the client's encoder may use no dynamic
        // table octets.
        state.http2_settings_frame(server);
        state.http2_settings(server, 1, 0);
        // RFC 9113 section 6.5.3: until the client acknowledges the frame,
        // the previous 4096-octet limit stays active.
        let before = state.http2_fragment(
            client,
            1,
            BlockFragment::Headers,
            origin(1),
            &[0x3f, 0xe1, 0x1f, 0x82],
            true,
        );
        assert_eq!(
            before.block.map(|block| block.stop),
            Some(Stop::Complete),
            "the old table size stays usable before the ACK"
        );
        state.http2_settings_ack(client);
        let after = state.http2_fragment(
            client,
            3,
            BlockFragment::Headers,
            origin(2),
            &[0x3f, 0xe1, 0x1f, 0x82],
            true,
        );
        assert_eq!(
            after.block.map(|block| block.stop),
            Some(Stop::Invalid),
            "a size update above the acknowledged limit is invalid"
        );
        let zero = state.http2_fragment(
            client,
            5,
            BlockFragment::Headers,
            origin(3),
            &[0x20, 0x82],
            true,
        );
        assert_eq!(zero.block.map(|block| block.stop), Some(Stop::Complete));
    }

    #[test]
    fn a_header_table_size_increase_waits_for_the_ack() {
        let mut state = SessionState::new(64 * 1024 * 1024);
        let (client, server) = keys();
        state.http2_settings_frame(server);
        state.http2_settings(server, 1, 8192);
        // 0x3f 0xe1 0x3f encodes a table size update to 8192.
        let before = state.http2_fragment(
            client,
            1,
            BlockFragment::Headers,
            origin(1),
            &[0x3f, 0xe1, 0x3f, 0x82],
            true,
        );
        assert_eq!(
            before.block.map(|block| block.stop),
            Some(Stop::Invalid),
            "the increase is not active before the ACK"
        );
        state.http2_settings_ack(client);
        let after = state.http2_fragment(
            client,
            3,
            BlockFragment::Headers,
            origin(2),
            &[0x3f, 0xe1, 0x3f, 0x82],
            true,
        );
        assert_eq!(after.block.map(|block| block.stop), Some(Stop::Complete));
    }

    #[test]
    fn a_reduced_header_table_size_requires_a_size_update() {
        let mut state = SessionState::new(64 * 1024 * 1024);
        let (client, server) = keys();
        // One dynamic entry at index 62, so an indexed field would resolve.
        let inserted = state.http2_fragment(
            client,
            1,
            BlockFragment::Headers,
            origin(1),
            &[0x40, 0x01, b'a', 0x01, b'1'],
            true,
        );
        assert_eq!(
            inserted.block.as_ref().map(|block| block.stop),
            Some(Stop::Complete)
        );
        // The server lowers the limit and the client acknowledges it.
        state.http2_settings_frame(server);
        state.http2_settings(server, 1, 0);
        state.http2_settings_ack(client);
        // RFC 9113 section 4.3.1: the block must begin with the size update,
        // so the indexed field is rejected without being decoded.
        let indexed =
            state.http2_fragment(client, 3, BlockFragment::Headers, origin(2), &[0xbe], true);
        let block = indexed
            .block
            .as_ref()
            .unwrap_or_else(|| unreachable!("END_HEADERS decoded the block"));
        assert_eq!(block.stop, Stop::SizeUpdateRequired);
        assert!(block.items.is_empty());
        assert_eq!(block.header_count, 0);
        // The update to zero satisfies the requirement; the static field
        // after it decodes.
        let update = state.http2_fragment(
            client,
            5,
            BlockFragment::Headers,
            origin(3),
            &[0x20, 0x82],
            true,
        );
        let block = update
            .block
            .as_ref()
            .unwrap_or_else(|| unreachable!("END_HEADERS decoded the block"));
        assert_eq!(block.stop, Stop::Complete);
        assert_eq!(block.header_count, 2);
    }

    #[test]
    fn a_reduced_limit_above_the_chosen_capacity_needs_no_update() {
        let mut state = SessionState::new(64 * 1024 * 1024);
        let (client, server) = keys();
        // The encoder already shrank its table to 1024 octets (RFC 7541
        // section 6.3 update, then the static `:method: GET`).
        let shrunk = state.http2_fragment(
            client,
            1,
            BlockFragment::Headers,
            origin(1),
            &[0x3f, 0xe1, 0x07, 0x82],
            true,
        );
        assert_eq!(shrunk.block.map(|block| block.stop), Some(Stop::Complete));
        // RFC 9113 section 4.3.1: lowering the maximum from 4096 to 2048 stays
        // above the table's current size, so nothing is evicted and the next
        // block owes no size update.
        state.http2_settings_frame(server);
        state.http2_settings(server, 1, 2048);
        state.http2_settings_ack(client);
        let plain =
            state.http2_fragment(client, 3, BlockFragment::Headers, origin(2), &[0x82], true);
        assert_eq!(plain.block.map(|block| block.stop), Some(Stop::Complete));
    }

    #[test]
    fn an_equal_or_increased_header_table_size_needs_no_update() {
        let mut state = SessionState::new(64 * 1024 * 1024);
        let (client, server) = keys();
        // Equal limit: nothing was evicted, so a plain block decodes.
        state.http2_settings_frame(server);
        state.http2_settings(server, 1, 4096);
        state.http2_settings_ack(client);
        let equal =
            state.http2_fragment(client, 1, BlockFragment::Headers, origin(1), &[0x82], true);
        assert_eq!(
            equal.block.map(|block| block.stop),
            Some(Stop::Complete),
            "an unchanged limit requires no update"
        );
        // Increase: the higher limit becomes usable, but no entry was evicted
        // on either side, so a plain block still decodes.
        state.http2_settings_frame(server);
        state.http2_settings(server, 1, 8192);
        state.http2_settings_ack(client);
        let increased =
            state.http2_fragment(client, 3, BlockFragment::Headers, origin(2), &[0x82], true);
        assert_eq!(
            increased.block.map(|block| block.stop),
            Some(Stop::Complete)
        );
        // The raise itself is announced by an update at a block start.
        let update = state.http2_fragment(
            client,
            5,
            BlockFragment::Headers,
            origin(3),
            &[0x3f, 0xe1, 0x3f, 0x82],
            true,
        );
        assert_eq!(update.block.map(|block| block.stop), Some(Stop::Complete));
    }

    #[test]
    fn a_normal_block_still_resolves_a_dynamic_index() {
        let mut state = SessionState::new(64 * 1024 * 1024);
        let (client, _) = keys();
        let inserted = state.http2_fragment(
            client,
            1,
            BlockFragment::Headers,
            origin(1),
            &[0x40, 0x01, b'a', 0x01, b'1'],
            true,
        );
        assert_eq!(
            inserted.block.as_ref().map(|block| block.stop),
            Some(Stop::Complete)
        );
        let indexed =
            state.http2_fragment(client, 3, BlockFragment::Headers, origin(2), &[0xbe], true);
        let block = indexed
            .block
            .as_ref()
            .unwrap_or_else(|| unreachable!("END_HEADERS decoded the block"));
        assert_eq!(block.stop, Stop::Complete);
        let header = block
            .headers()
            .next()
            .unwrap_or_else(|| unreachable!("one header"));
        assert_eq!((header.name.as_str(), header.value.as_str()), ("a", "1"));
    }

    #[test]
    fn abandoned_bodies_do_not_resume_after_skipped_frames() {
        let mut state = SessionState::new(64 * 1024 * 1024);
        let (client, _) = keys();
        let start = state.http2_data(
            client,
            Http2Data {
                stream_id: 1,
                data: b"a",
                flow_length: 1,
                end_stream: false,
                frame: 1,
                file: 1,
            },
        );
        assert_eq!(start.total, 1);
        assert!(!start.failure.is_some());
        // The frame cap skipped bytes 2 and 3 in this direction, so the visible
        // fragments must not complete as if the body were contiguous.
        state.http2_abandon_bodies(client);
        let end = state.http2_data(
            client,
            Http2Data {
                stream_id: 1,
                data: b"c",
                flow_length: 1,
                end_stream: true,
                frame: 3,
                file: 3,
            },
        );
        assert!(end.failure.is_some());
        assert_eq!(end.total, 0);
        assert!(end.data.is_none());
    }

    #[test]
    fn settings_sent_while_discarding_do_not_shift_acks() {
        let mut state = SessionState::new(64 * 1024 * 1024);
        let (client, server) = keys();
        for _ in 0..MAX_OUTSTANDING_SETTINGS {
            state.http2_settings_frame(server);
        }
        // Frame nine is discarded. Frame ten arrives after ACK one frees a
        // queue slot; it must stay discarded too, or ACK nine would apply it.
        state.http2_settings_frame(server);
        state.http2_settings(server, 5, 32_768);
        state.http2_settings_ack(client);
        state.http2_settings_frame(server);
        state.http2_settings(server, 5, 49_152);
        for _ in 0..MAX_OUTSTANDING_SETTINGS - 1 {
            state.http2_settings_ack(client);
        }
        // ACKs nine and ten consume the two discarded frames.
        state.http2_settings_ack(client);
        state.http2_settings_ack(client);
        assert_eq!(
            state.http2_peer_max_frame_size(client),
            DEFAULT_MAX_FRAME_SIZE,
            "neither discarded frame may be applied"
        );
    }

    #[test]
    fn settings_beyond_the_outstanding_queue_are_discarded() {
        let mut state = SessionState::new(64 * 1024 * 1024);
        let (client, server) = keys();
        for _ in 0..MAX_OUTSTANDING_SETTINGS {
            state.http2_settings_frame(server);
        }
        // The ninth frame is dropped with its value; it still receives an ACK.
        state.http2_settings_frame(server);
        state.http2_settings(server, 5, 32_768);
        for _ in 0..MAX_OUTSTANDING_SETTINGS {
            state.http2_settings_ack(client);
            assert_eq!(
                state.http2_peer_max_frame_size(client),
                DEFAULT_MAX_FRAME_SIZE,
                "the eight queued frames carry no value"
            );
        }
        // The eighth ACK must not activate the discarded ninth frame; the
        // ninth ACK consumes its count and still applies nothing.
        state.http2_settings_ack(client);
        assert_eq!(
            state.http2_peer_max_frame_size(client),
            DEFAULT_MAX_FRAME_SIZE,
            "the overflow value is never applied"
        );
    }

    #[test]
    fn an_evicted_unfinished_body_cannot_complete_from_a_suffix() {
        let mut state = SessionState::new(64 * 1024 * 1024);
        let (client, _) = keys();
        let start = state.http2_data(client, data_input(b"A", 1, false, 1));
        assert_eq!(start.total, 1);
        assert!(!start.failure.is_some());
        // One stream per slot fills the table; the last creation evicts
        // stream 1, the least recently used.
        for index in 0..MAX_STREAMS {
            let stream_id = u32::try_from(index).unwrap_or(0).saturating_add(2);
            let frame = u64::try_from(index).unwrap_or(0).saturating_add(2);
            let _ = state.http2_data(
                client,
                Http2Data {
                    stream_id,
                    data: b"x",
                    flow_length: 1,
                    end_stream: false,
                    frame,
                    file: frame,
                },
            );
        }
        // Stream 1 returns with only the tail of its body.
        let suffix = state.http2_data(
            client,
            Http2Data {
                stream_id: 1,
                data: b"B",
                flow_length: 1,
                end_stream: true,
                frame: 1000,
                file: 1000,
            },
        );
        assert!(suffix.evicted, "the recreated stream evicts another one");
        assert!(
            suffix.failure.is_some(),
            "the missing prefix fails the body"
        );
        assert_eq!(suffix.total, 0);
        assert_eq!(suffix.fragment_count, 0);
        assert!(suffix.data.is_none());
    }

    #[test]
    fn a_repeatedly_evicted_unfinished_body_stays_lost() {
        let mut state = SessionState::new(64 * 1024 * 1024);
        let (client, _) = keys();
        let data = |stream_id, data: &'static [u8], end_stream, frame| Http2Data {
            stream_id,
            data,
            flow_length: data.len(),
            end_stream,
            frame,
            file: frame,
        };
        // Completed filler bodies leave no lost marker when evicted, so only
        // stream 1 can be marked and the marker queue never overflows.
        let fill = |state: &mut SessionState, first: u32, frame: u64| {
            for index in 0..u32::try_from(MAX_STREAMS).unwrap_or(0) {
                let _ = state.http2_data(
                    client,
                    data(
                        first.saturating_add(index),
                        b"x",
                        true,
                        frame.saturating_add(u64::from(index)),
                    ),
                );
            }
        };
        let _ = state.http2_data(client, data(1, b"A", false, 1));
        fill(&mut state, 2, 2);
        // Stream 1 returns after its first eviction: the body is failed.
        let first = state.http2_data(client, data(1, b"B", false, 1000));
        assert!(first.failure.is_some());
        // A second eviction of the failed, still unfinished body.
        fill(&mut state, 2000, 2000);
        let second = state.http2_data(client, data(1, b"C", true, 5000));
        assert!(
            second.failure.is_some(),
            "the second eviction kept the loss"
        );
        assert!(second.data.is_none());
    }

    #[test]
    fn a_dropped_stream_table_cannot_complete_a_body_from_a_suffix() {
        let mut state = SessionState::new(64 * 1024);
        let (client, server) = keys();
        let chunk = vec![0x41_u8; 40 * 1024];
        let data = |stream_id, data, end_stream, frame| Http2Data {
            stream_id,
            data,
            flow_length: data.len(),
            end_stream,
            frame,
            file: frame,
        };
        let _ = state.http2_data(client, data(1, &chunk, false, 1));
        // The second chunk makes the conversation's stream table larger than
        // the whole budget, so the table is dropped with stream 1's prefix.
        let _ = state.http2_data(client, data(1, &chunk, false, 2));
        assert!(state.take_dropped(), "the budget dropped the stream table");
        // Another path recreates the table before stream 1 sends again.
        state.http2_record_request(client.conversation, 3, 3, 3, None, None);
        let tail = state.http2_data(client, data(1, b"tail", true, 4));
        assert!(tail.failure.is_some(), "the lost prefix fails the body");
        assert!(tail.data.is_none());
        // The server stored no body in the lost table, so its bodies are
        // whole.
        let answer = state.http2_data(server, data(3, b"ok", true, 5));
        assert!(!answer.failure.is_some());
        assert_eq!(answer.data.as_deref(), Some(&b"ok"[..]));
    }

    #[test]
    fn a_body_stays_lost_when_its_direction_is_evicted_before_its_table() {
        let mut state = SessionState::new(64 * 1024 * 1024);
        let (client, server) = keys();
        let _ = state.http2_data(client, data_input(b"A", 1, false, 1));
        // One shared order can evict the direction first; a SETTINGS frame
        // recreates it, and the stream table is evicted after that.
        let _ = state.http2.take_with(&mut state.budget, &client);
        state.http2_settings_frame(client);
        state.http2_settings_frame(server);
        let _ = state
            .http2_streams
            .take_with(&mut state.budget, &client.conversation);
        let tail = state.http2_data(client, data_input(b"B", 1, true, 2));
        assert!(tail.failure.is_some(), "the lost prefix fails the body");
        assert!(tail.data.is_none());
        // The server stored no body in the lost table, so its bodies are
        // whole.
        let answer = state.http2_data(
            server,
            Http2Data {
                stream_id: 3,
                ..data_input(b"ok", 2, true, 3)
            },
        );
        assert!(!answer.failure.is_some());
        assert_eq!(answer.data.as_deref(), Some(&b"ok"[..]));
    }

    #[test]
    fn an_empty_data_frame_keeps_the_marker_of_an_evicted_direction() {
        let mut state = SessionState::new(64 * 1024 * 1024);
        let (client, _) = keys();
        let _ = state.http2_data(client, data_input(b"A", 1, false, 1));
        let _ = state.http2.take_with(&mut state.budget, &client);
        // An empty DATA frame recreates the direction while its stream
        // table is out of the store, then the table is evicted.
        let _ = state.http2_data(client, data_input(b"", 0, false, 2));
        let _ = state
            .http2_streams
            .take_with(&mut state.budget, &client.conversation);
        let tail = state.http2_data(client, data_input(b"B", 1, true, 3));
        assert!(tail.failure.is_some(), "the lost prefix fails the body");
        assert!(tail.data.is_none());
    }

    #[test]
    fn a_cut_body_stays_lost_when_its_stream_table_is_dropped() {
        let mut state = SessionState::new(64 * 1024);
        let (client, server) = keys();
        let chunk = vec![0x41_u8; 40 * 1024];
        let data = |stream_id, data, end_stream, frame| Http2Data {
            stream_id,
            data,
            flow_length: data.len(),
            end_stream,
            frame,
            file: frame,
        };
        // The client's only body state is stream 1's cut first DATA frame.
        state.http2_abandon_stream_body(client, 1);
        // The server's body then outgrows the budget and takes the table.
        let _ = state.http2_data(server, data(3, &chunk, false, 2));
        let _ = state.http2_data(server, data(3, &chunk, false, 3));
        assert!(state.take_dropped());
        let tail = state.http2_data(client, data(1, b"tail", true, 4));
        assert!(tail.failure.is_some(), "the cut prefix stays lost");
    }

    /// Start one direction of other conversations, oldest first, until
    /// `gone` holds, so the budget evicts the state stored before them.
    fn evict_until(state: &mut SessionState, mut gone: impl FnMut(&mut SessionState) -> bool) {
        for port in 1..=u16::MAX {
            if gone(state) {
                break;
            }
            let (conversation, _) =
                ConversationKey::ipv4([198, 51, 100, 1], port, [198, 51, 100, 2], 443);
            state.http2_settings_frame(Http2Key {
                conversation,
                direction: 0,
            });
        }
        assert!(gone(state), "the budget evicted the state");
        assert!(state.take_evicted());
    }

    #[test]
    fn a_body_stays_lost_when_its_whole_conversation_is_evicted() {
        let mut state = SessionState::new(64 * 1024);
        let (client, _) = keys();
        let _ = state.http2_data(client, data_input(b"A", 1, false, 1));
        evict_until(&mut state, |state| {
            !state.http2.contains_key(&client)
                && !state.http2_streams.contains_key(&client.conversation)
        });
        let tail = state.http2_data(client, data_input(b"B", 1, true, 2));
        assert!(tail.failure.is_some(), "the lost prefix fails the body");
        assert!(tail.data.is_none());
    }

    #[test]
    fn a_surviving_peer_keeps_the_loss_of_an_evicted_direction() {
        let mut state = SessionState::new(64 * 1024);
        let (client, server) = keys();
        let _ = state.http2_data(client, data_input(b"A", 1, false, 1));
        state.http2_settings_frame(server);
        evict_until(&mut state, |state| {
            !state.http2_streams.contains_key(&client.conversation)
        });
        assert!(!state.http2.contains_key(&client));
        assert!(
            state
                .http2
                .peek(&server)
                .is_some_and(|server| server.peer_body_lost),
            "the server direction holds the client's loss"
        );
        let tail = state.http2_data(client, data_input(b"B", 1, true, 2));
        assert!(tail.failure.is_some(), "the lost prefix fails the body");
        // The server stored no body in the lost table, so its bodies are
        // whole.
        let answer = state.http2_data(
            server,
            Http2Data {
                stream_id: 3,
                ..data_input(b"ok", 2, true, 3)
            },
        );
        assert!(!answer.failure.is_some());
        assert_eq!(answer.data.as_deref(), Some(&b"ok"[..]));
    }

    #[test]
    fn a_dropped_table_keeps_its_loss_when_the_direction_is_evicted() {
        let mut state = SessionState::new(64 * 1024);
        let (client, _) = keys();
        let chunk = vec![0x41_u8; 40 * 1024];
        let _ = state.http2_data(client, data_input(&chunk, chunk.len(), false, 1));
        // The second chunk makes the stream table larger than the whole
        // budget, so it is dropped with the body's prefix.
        let _ = state.http2_data(client, data_input(&chunk, chunk.len(), false, 2));
        assert!(state.take_dropped(), "the budget dropped the stream table");
        evict_until(&mut state, |state| !state.http2.contains_key(&client));
        let tail = state.http2_data(client, data_input(b"tail", 4, true, 3));
        assert!(tail.failure.is_some(), "the lost prefix fails the body");
        assert!(tail.data.is_none());
    }

    #[test]
    fn a_full_lost_direction_record_fails_directions_without_a_peer() {
        let mut state = SessionState::new(64 * 1024 * 1024);
        for port in 0..=u16::try_from(MAX_LOST_DIRECTIONS).unwrap_or(u16::MAX) {
            let (conversation, _) =
                ConversationKey::ipv4([198, 51, 100, 1], port, [198, 51, 100, 2], 443);
            state.http2_lost.record(
                Lost::Body,
                Http2Key {
                    conversation,
                    direction: 0,
                },
            );
        }
        assert!(state.http2_lost.overflowed(Lost::Body));
        let (client, server) = keys();
        // A direction with nothing of its conversation left may have lost a
        // body the record could not name.
        let tail = state.http2_data(server, data_input(b"B", 1, true, 1));
        assert!(tail.failure.is_some(), "the full record fails the body");
        // An opening SYN after the overflow starts a connection the record
        // has kept every loss of.
        let (other, _) = ConversationKey::ipv4([192, 0, 2, 7], 40_001, [192, 0, 2, 8], 443);
        open_connection(&mut state, other);
        let (opened, answered) = (
            Http2Key {
                conversation: other,
                direction: client.direction,
            },
            Http2Key {
                conversation: other,
                direction: server.direction,
            },
        );
        state.http2_mark(opened);
        let request = state.http2_data(opened, data_input(b"q", 1, true, 2));
        assert!(!request.failure.is_some());
        let answer = state.http2_data(answered, data_input(b"a", 1, true, 3));
        assert!(!answer.failure.is_some());
    }

    #[test]
    fn a_full_lost_direction_record_fails_the_peer_that_starts_second() {
        let mut state = SessionState::new(64 * 1024 * 1024);
        for port in 0..=u16::try_from(MAX_LOST_DIRECTIONS).unwrap_or(u16::MAX) {
            let (conversation, _) =
                ConversationKey::ipv4([198, 51, 100, 1], port, [198, 51, 100, 2], 443);
            state.http2_lost.record(
                Lost::Body,
                Http2Key {
                    conversation,
                    direction: 0,
                },
            );
        }
        let (client, server) = keys();
        // The server starts first, so the client's later start finds a peer
        // and must take the loss the full record could not name from it.
        state.http2_settings_frame(server);
        let tail = state.http2_data(client, data_input(b"B", 1, true, 1));
        assert!(
            tail.failure.is_some(),
            "the full record fails the client's body"
        );
        assert!(tail.data.is_none());
    }

    /// Fill the lost-direction record past its slots with other
    /// conversations.
    fn overflow_lost_directions(state: &mut SessionState) {
        for port in 0..=u16::try_from(MAX_LOST_DIRECTIONS).unwrap_or(u16::MAX) {
            let (conversation, _) =
                ConversationKey::ipv4([198, 51, 100, 1], port, [198, 51, 100, 2], 443);
            state.http2_lost.record(
                Lost::Body,
                Http2Key {
                    conversation,
                    direction: 0,
                },
            );
        }
        assert!(state.http2_lost.overflowed(Lost::Body));
    }

    #[test]
    fn a_peer_started_before_an_overflow_keeps_the_recorded_loss() {
        let mut state = SessionState::new(64 * 1024);
        let (client, server) = keys();
        let _ = state.http2_data(client, data_input(b"A", 1, false, 1));
        evict_until(&mut state, |state| {
            !state.http2.contains_key(&client)
                && !state.http2_streams.contains_key(&client.conversation)
        });
        assert!(state.http2_lost.contains(Lost::Body, client));
        // The server starts first and takes the client's recorded loss, so
        // the record overflowing afterwards cannot forget it.
        state.http2_settings_frame(server);
        assert!(!state.http2_lost.contains(Lost::Body, client));
        overflow_lost_directions(&mut state);
        let tail = state.http2_data(client, data_input(b"B", 1, true, 2));
        assert!(tail.failure.is_some(), "the lost prefix fails the body");
        assert!(tail.data.is_none());
    }

    /// One segment of the connection on `conversation`.
    fn segment(
        state: &mut SessionState,
        conversation: ConversationKey,
        direction: usize,
        (sequence, acknowledgement): (u32, u32),
        (syn, ack): (bool, bool),
    ) {
        let _ = state.tcp_stream(
            conversation,
            crate::state::TcpSegment {
                direction,
                sequence,
                acknowledgement,
                syn,
                ack,
                fin: false,
                rst: false,
            },
            false,
        );
    }

    /// Send the opening SYN with sequence number `isn` on `conversation`.
    fn open_syn(state: &mut SessionState, conversation: ConversationKey, isn: u32) {
        segment(state, conversation, 0, (isn, 0), (true, false));
    }

    /// Complete a handshake on `conversation`: the SYN and its SYN-ACK.
    fn open_connection(state: &mut SessionState, conversation: ConversationKey) {
        open_syn(state, conversation, 1_000);
        segment(state, conversation, 1, (5_000, 1_001), (true, true));
    }

    #[test]
    fn a_connection_opened_after_an_overflow_keeps_whole_bodies() {
        let mut state = SessionState::new(64 * 1024 * 1024);
        overflow_lost_directions(&mut state);
        let (client, server) = keys();
        open_connection(&mut state, client.conversation);
        // The server's SETTINGS arrive first and, through
        // SETTINGS_INITIAL_WINDOW_SIZE, start the client direction too.
        state.http2_settings_frame(server);
        state.http2_settings(server, 4, 65_535);
        state.http2_mark(client);
        let request = state.http2_data(client, data_input(b"q", 1, true, 1));
        assert!(!request.failure.is_some());
        assert_eq!(request.data.as_deref(), Some(&b"q"[..]));
        let answer = state.http2_data(server, data_input(b"a", 1, true, 2));
        assert!(!answer.failure.is_some());
        assert_eq!(answer.data.as_deref(), Some(&b"a"[..]));
    }

    #[test]
    fn a_connection_opened_after_an_overflow_records_its_loss() {
        let mut state = SessionState::new(64 * 1024);
        overflow_lost_directions(&mut state);
        let (client, _) = keys();
        open_connection(&mut state, client.conversation);
        let _ = state.http2_data(client, data_input(b"A", 1, false, 1));
        // The connection's segments keep its TCP state in use while other
        // conversations evict its HTTP/2 state.
        evict_until(&mut state, |state| {
            segment(state, client.conversation, 0, (1_001, 5_001), (false, true));
            !state.http2.contains_key(&client)
                && !state.http2_streams.contains_key(&client.conversation)
        });
        assert!(state.tcp_opened(client.conversation).is_some());
        let tail = state.http2_data(client, data_input(b"B", 1, true, 2));
        assert!(tail.failure.is_some(), "the record kept the loss");
        assert!(tail.data.is_none());
    }

    #[test]
    fn a_syn_ack_restart_does_not_open_a_connection() {
        let mut state = SessionState::new(64 * 1024 * 1024);
        overflow_lost_directions(&mut state);
        let (client, _) = keys();
        // The capture joins mid-connection, so the server's sequence base is
        // only inferred, and a late SYN-ACK from the original handshake
        // restarts the conversation. It may answer the current handshake,
        // so it does not show the connection started after the overflow.
        for (sequence, syn) in [(5_000, false), (9_000, true)] {
            segment(
                &mut state,
                client.conversation,
                1,
                (sequence, 1_001),
                (syn, true),
            );
        }
        assert_eq!(state.tcp_opened(client.conversation), None);
        let tail = state.http2_data(client, data_input(b"B", 1, true, 1));
        assert!(
            tail.failure.is_some(),
            "the record may have forgotten this loss"
        );
    }

    #[test]
    fn an_overflow_after_the_syn_fails_directions_without_a_peer() {
        let mut state = SessionState::new(64 * 1024 * 1024);
        let (client, _) = keys();
        open_connection(&mut state, client.conversation);
        overflow_lost_directions(&mut state);
        let tail = state.http2_data(client, data_input(b"B", 1, true, 1));
        assert!(
            tail.failure.is_some(),
            "the record may have forgotten this loss"
        );
    }

    #[test]
    fn a_preface_without_a_syn_keeps_a_full_record_loss() {
        let mut state = SessionState::new(64 * 1024 * 1024);
        overflow_lost_directions(&mut state);
        let (client, _) = keys();
        state.http2_mark(client);
        let body = state.http2_data(client, data_input(b"A", 1, true, 1));
        assert!(
            body.failure.is_some(),
            "nothing shows the connection started here"
        );
    }

    #[test]
    fn a_preface_after_an_eviction_keeps_the_loss() {
        let mut state = SessionState::new(64 * 1024);
        let (client, _) = keys();
        state.http2_mark(client);
        let _ = state.http2_data(client, data_input(b"A", 1, false, 1));
        evict_until(&mut state, |state| {
            !state.http2.contains_key(&client)
                && !state.http2_streams.contains_key(&client.conversation)
        });
        // A retransmitted first segment repeats the preface; the body's
        // prefix is still lost.
        state.http2_mark(client);
        let tail = state.http2_data(client, data_input(b"B", 1, true, 2));
        assert!(tail.failure.is_some(), "the lost prefix fails the body");
        assert!(tail.data.is_none());
    }

    #[test]
    fn a_repeated_preface_keeps_a_later_loss() {
        let mut state = SessionState::new(64 * 1024 * 1024);
        let (client, _) = keys();
        state.http2_mark(client);
        state.http2_abandon_bodies(client);
        state.http2_mark(client);
        let body = state.http2_data(client, data_input(b"A", 1, true, 1));
        assert!(body.failure.is_some(), "skipped frames still fail the body");
    }

    #[test]
    fn a_handshake_clears_the_loss_of_an_earlier_connection() {
        let mut state = SessionState::new(64 * 1024 * 1024);
        let (client, _) = keys();
        state.http2_lost.record(Lost::Body, client);
        open_syn(&mut state, client.conversation, 1_000);
        assert!(
            state.http2_lost.contains(Lost::Body, client),
            "a SYN alone may be a duplicate"
        );
        segment(
            &mut state,
            client.conversation,
            1,
            (5_000, 1_001),
            (true, true),
        );
        assert!(!state.http2_lost.contains(Lost::Body, client));
        state.http2_mark(client);
        let body = state.http2_data(client, data_input(b"A", 1, true, 1));
        assert!(!body.failure.is_some());
    }

    #[test]
    fn a_syn_without_its_syn_ack_keeps_the_loss() {
        let mut state = SessionState::new(64 * 1024 * 1024);
        let (client, _) = keys();
        open_connection(&mut state, client.conversation);
        let _ = state.http2_data(client, data_input(b"A", 1, false, 1));
        // A late SYN with another sequence number restarts the
        // conversation. Neither a retransmitted SYN-ACK of the first
        // handshake nor the opener's own SYN-ACK answers it, and the
        // server's ACK shows the connection goes on, so the body's prefix
        // is lost.
        open_syn(&mut state, client.conversation, 7_000);
        for (direction, numbers, flags) in [
            (1, (5_000, 1_001), (true, true)),
            (0, (7_000, 7_001), (true, true)),
            (1, (5_001, 1_002), (false, true)),
        ] {
            segment(&mut state, client.conversation, direction, numbers, flags);
        }
        assert_eq!(state.tcp_opened(client.conversation), None);
        let tail = state.http2_data(client, data_input(b"B", 1, true, 2));
        assert!(tail.failure.is_some(), "the lost prefix fails the body");
        assert!(tail.data.is_none());
    }

    /// The server raises the largest frame the client may send to 32768,
    /// and the client acknowledges it.
    fn raise_client_frame_limit(state: &mut SessionState) {
        let (client, server) = keys();
        state.http2_settings_frame(server);
        state.http2_settings(server, 5, 32_768);
        state.http2_settings_ack(client);
        assert_eq!(state.http2_peer_max_frame_size(client), 32_768);
    }

    /// Whether `key` is stored with its HPACK table out of step.
    fn table_lost(state: &SessionState, key: Http2Key) -> bool {
        state
            .http2
            .peek(&key)
            .is_some_and(|direction| direction.table.is_lost())
    }

    #[test]
    fn an_evicted_direction_starts_again_with_its_state_lost() {
        let mut state = SessionState::new(64 * 1024);
        let (client, server) = keys();
        raise_client_frame_limit(&mut state);
        let _ = state.http2_data(client, data_input(b"a", 1, true, 1));
        evict_until(&mut state, |state| {
            let _ = state.http2.get_with(&mut state.budget, &server);
            !state.http2.contains_key(&client)
        });
        assert!(
            state
                .http2
                .peek(&server)
                .is_some_and(|server| server.peer_state_lost),
            "the server direction holds the client's lost state"
        );
        // The acknowledged limit went with the client direction, so only
        // the protocol maximum bounds its frames (RFC 9113 section 6.5.2).
        assert_eq!(state.http2_peer_max_frame_size(client), MAX_MAX_FRAME_SIZE);
        // The server's WINDOW_UPDATE credits a window that is gone.
        assert_eq!(state.http2_window_update(server, 0, 10, 2), None);
        assert!(table_lost(&state, client));
        let data = state.http2_data(client, data_input(b"b", 1, true, 3));
        assert_eq!(data.windows, None);
        assert!(data.failure.is_none(), "no body was in progress");
    }

    #[test]
    fn a_whole_evicted_conversation_starts_again_with_its_state_lost() {
        let mut state = SessionState::new(64 * 1024);
        let (client, server) = keys();
        raise_client_frame_limit(&mut state);
        evict_until(&mut state, |state| {
            !state.http2.contains_key(&client) && !state.http2.contains_key(&server)
        });
        assert!(state.http2_lost.contains(Lost::State, client));
        assert_eq!(state.http2_peer_max_frame_size(client), MAX_MAX_FRAME_SIZE);
        assert!(
            state.http2_lost.contains(Lost::State, client),
            "reading the limit claims nothing"
        );
        let data = state.http2_data(client, data_input(b"b", 1, true, 1));
        assert_eq!(data.windows, None);
        assert!(table_lost(&state, client));
    }

    #[test]
    fn a_lost_settings_queue_leaves_the_peer_limits_unknown() {
        let mut state = SessionState::new(64 * 1024);
        let (client, server) = keys();
        raise_client_frame_limit(&mut state);
        // The server sends another SETTINGS frame and is evicted before the
        // client acknowledges it, so that ACK can change the client's limit
        // unseen.
        state.http2_settings_frame(server);
        state.http2_settings(server, 5, 16_384);
        evict_until(&mut state, |state| {
            let _ = state.http2.get_with(&mut state.budget, &client);
            !state.http2.contains_key(&server)
        });
        assert_eq!(state.http2_peer_max_frame_size(client), MAX_MAX_FRAME_SIZE);
        state.http2_settings_ack(client);
        assert_eq!(
            state.http2_peer_max_frame_size(client),
            MAX_MAX_FRAME_SIZE,
            "the ACK cannot be paired with its frame"
        );
    }

    #[test]
    fn a_direction_starting_beside_a_lost_settings_queue_has_unknown_limits() {
        let mut state = SessionState::new(64 * 1024);
        let (client, server) = keys();
        // The server raises the client's limit, but the client has sent
        // nothing yet when the server is evicted.
        state.http2_settings_frame(server);
        state.http2_settings(server, 5, 32_768);
        evict_until(&mut state, |state| !state.http2.contains_key(&server));
        state.http2_settings_frame(server);
        assert!(!state.http2.contains_key(&client));
        state.http2_settings_ack(client);
        assert_eq!(
            state.http2_peer_max_frame_size(client),
            MAX_MAX_FRAME_SIZE,
            "the raised limit may be acknowledged unseen"
        );
    }

    #[test]
    fn a_handshake_clears_a_lost_state() {
        let mut state = SessionState::new(64 * 1024 * 1024);
        let (client, _) = keys();
        state.http2_lost.record(Lost::State, client);
        open_connection(&mut state, client.conversation);
        assert!(!state.http2_lost.contains(Lost::State, client));
        assert_eq!(
            state.http2_peer_max_frame_size(client),
            DEFAULT_MAX_FRAME_SIZE
        );
        let data = state.http2_data(client, data_input(b"a", 1, true, 1));
        assert!(data.windows.is_some());
        assert!(!table_lost(&state, client));
    }

    #[test]
    fn a_full_state_record_loses_the_state_of_directions_without_a_handshake() {
        let mut state = SessionState::new(64 * 1024 * 1024);
        for port in 0..=u16::try_from(MAX_LOST_DIRECTIONS).unwrap_or(u16::MAX) {
            let (conversation, _) =
                ConversationKey::ipv4([198, 51, 100, 1], port, [198, 51, 100, 2], 443);
            state.http2_lost.record(
                Lost::State,
                Http2Key {
                    conversation,
                    direction: 0,
                },
            );
        }
        assert!(state.http2_lost.overflowed(Lost::State));
        assert!(!state.http2_lost.overflowed(Lost::Body));
        let (client, _) = keys();
        let joined = state.http2_data(client, data_input(b"a", 1, true, 1));
        assert_eq!(joined.windows, None, "the record may have forgotten it");
        assert!(joined.failure.is_none(), "the body record did not overflow");
        let (other, _) = ConversationKey::ipv4([192, 0, 2, 7], 40_001, [192, 0, 2, 8], 443);
        open_connection(&mut state, other);
        let opened = Http2Key {
            conversation: other,
            direction: 0,
        };
        let fresh = state.http2_data(opened, data_input(b"a", 1, true, 2));
        assert!(fresh.windows.is_some(), "it opened after the overflow");
        assert!(!table_lost(&state, opened));
    }

    #[test]
    fn a_new_connection_does_not_inherit_unfinished_bodies() {
        let mut state = SessionState::new(64 * 1024 * 1024);
        let (client, server) = keys();
        open_connection(&mut state, client.conversation);
        let _ = state.http2_data(client, data_input(b"A", 1, false, 1));
        let _ = state.http2_data(server, data_input(b"a", 1, false, 2));
        open_syn(&mut state, client.conversation, 7_000);
        segment(
            &mut state,
            client.conversation,
            1,
            (9_000, 7_001),
            (true, true),
        );
        state.http2_mark(client);
        let request = state.http2_data(client, data_input(b"q", 1, true, 3));
        assert!(!request.failure.is_some());
        assert_eq!(request.data.as_deref(), Some(&b"q"[..]));
        let answer = state.http2_data(server, data_input(b"r", 1, true, 4));
        assert!(!answer.failure.is_some());
        assert_eq!(answer.data.as_deref(), Some(&b"r"[..]));
    }

    #[test]
    fn a_full_lost_marker_queue_fails_new_streams_conservatively() {
        let mut state = SessionState::new(64 * 1024 * 1024);
        let (client, _) = keys();
        // Fill the table, then evict more unfinished streams than the marker
        // queue can name.
        let creations = MAX_STREAMS
            .saturating_add(MAX_LOST_STREAMS)
            .saturating_add(1);
        for index in 0..creations {
            let stream_id = u32::try_from(index).unwrap_or(0).saturating_add(1);
            let frame = u64::try_from(index).unwrap_or(0).saturating_add(1);
            let _ = state.http2_data(
                client,
                Http2Data {
                    stream_id,
                    data: b"x",
                    flow_length: 1,
                    end_stream: false,
                    frame,
                    file: frame,
                },
            );
        }
        // The queue overflowed, so even a stream that was never evicted
        // starts failed rather than risk completing from a suffix.
        let fresh = state.http2_data(
            client,
            Http2Data {
                stream_id: 1_000_000,
                data: b"z",
                flow_length: 1,
                end_stream: true,
                frame: 10_000,
                file: 10_000,
            },
        );
        assert!(fresh.failure.is_some());
        assert_eq!(fresh.total, 0);
        assert!(fresh.data.is_none());
    }

    #[test]
    fn interrupting_an_open_block_marks_the_table_lost() {
        let mut state = SessionState::new(64 * 1024 * 1024);
        let (client, _) = keys();
        // Nothing is open: the direction is left unchanged.
        assert!(!state.http2_interrupt_pending(client));
        // A block whose END_HEADERS never arrived buffered a table insert.
        let open = state.http2_fragment(
            client,
            1,
            BlockFragment::Headers,
            origin(1),
            &[0x40, 0x01, b'a', 0x01, b'1'],
            false,
        );
        assert!(open.block.is_none());
        assert!(state.http2_interrupt_pending(client));
        assert!(
            !state.http2_interrupt_pending(client),
            "the interrupt is one-shot"
        );
        // The buffered insert never reached the table, so a dynamic index
        // reports the loss instead of resolving a stale entry.
        let indexed =
            state.http2_fragment(client, 3, BlockFragment::Headers, origin(2), &[0xbe], true);
        assert_eq!(
            indexed.block.map(|block| block.stop),
            Some(Stop::Desynchronized)
        );
        // A block that overflowed is no longer waiting for its END_HEADERS.
        let oversized = vec![0_u8; MAX_BLOCK_BYTES.saturating_add(1)];
        let overflow = state.http2_fragment(
            client,
            5,
            BlockFragment::Headers,
            origin(3),
            &oversized,
            false,
        );
        assert!(overflow.overflow);
        assert!(state.http2_interrupt_pending(client));
        let continuation =
            state.http2_fragment(client, 5, BlockFragment::Continuation, origin(4), &[], true);
        assert!(continuation.unexpected, "the discarding marker was cleared");
    }

    #[test]
    fn a_zero_window_change_queues_no_stream_window() {
        let mut state = SessionState::new(64 * 1024 * 1024);
        let (client, server) = keys();
        // RFC 9113 section 6.9: a zero increment moves no window, and neither
        // does a HEADERS frame that ends its stream, which reaches the body
        // path with no flow-controlled octets. Neither may queue a stream
        // entry that could displace an open stream's window.
        let change = state.http2_window_update(client, 7, 0, 1);
        assert!(change.is_some_and(|(before, after)| before == after));
        let _ = state.http2_data(
            server,
            Http2Data {
                stream_id: 9,
                data: b"",
                flow_length: 0,
                end_stream: true,
                frame: 2,
                file: 2,
            },
        );
        // The next capture frame applies whatever was queued.
        let _ = state.http2_window_update(client, 0, 1, 3);
        let _ = state.http2_window_update(server, 0, 1, 3);
        for key in [client, server] {
            let streams = state
                .http2
                .peek(&key)
                .and_then(|direction| direction.windows.as_ref())
                .map_or(0, |windows| windows.streams.len());
            assert_eq!(streams, 0);
        }
    }

    #[test]
    fn a_reset_fails_an_unfinished_body_only() {
        let mut state = SessionState::new(64 * 1024 * 1024);
        let (client, _) = keys();
        let data = |stream_id, data: &'static [u8], end_stream, frame| Http2Data {
            stream_id,
            data,
            flow_length: data.len(),
            end_stream,
            frame,
            file: frame,
        };
        let _ = state.http2_data(client, data(1, b"a", false, 1));
        state.http2_reset_stream(client.conversation, 1);
        state.http2_reset_stream(client.conversation, 3);
        // RFC 9113 section 6.4: DATA sent before the peer saw the reset can
        // still arrive. Stream 1 had a body under way, so the late fragment
        // is a suffix and the body fails; stream 3 had none, so its first
        // DATA frame is a whole body.
        let late = state.http2_data(client, data(1, b"c", true, 2));
        assert!(late.failure.is_some());
        assert!(late.data.is_none());
        let fresh = state.http2_data(client, data(3, b"x", true, 3));
        assert!(!fresh.failure.is_some());
        assert_eq!(fresh.total, 1);
    }

    #[test]
    fn a_cut_data_frame_fails_only_its_own_stream() {
        let mut state = SessionState::new(64 * 1024 * 1024);
        let (client, _) = keys();
        let data = |stream_id, data: &'static [u8], end_stream, frame| Http2Data {
            stream_id,
            data,
            flow_length: data.len(),
            end_stream,
            frame,
            file: frame,
        };
        let _ = state.http2_data(client, data(1, b"a", false, 1));
        let _ = state.http2_data(client, data(3, b"b", false, 1));
        // Stream 1's next DATA frame was cut short.
        state.http2_abandon_stream_body(client, 1);
        let other = state.http2_data(client, data(3, b"c", true, 2));
        assert!(!other.failure.is_some(), "stream 3 lost nothing");
        assert_eq!(other.total, 2);
        let cut = state.http2_data(client, data(1, b"d", true, 2));
        assert!(cut.failure.is_some());
    }

    #[test]
    fn sequential_streams_keep_the_window_list_bounded() {
        let mut state = SessionState::new(64 * 1024 * 1024);
        let (client, _) = keys();
        // One long connection opens stream after stream (RFC 9113 section
        // 5.1.1 makes client identifiers odd and increasing).
        let streams = u32::try_from(MAX_STREAMS).unwrap_or(0).saturating_mul(16);
        for index in 0..streams {
            let frame = u64::from(index).saturating_add(1);
            let _ = state.http2_data(
                client,
                Http2Data {
                    stream_id: index.saturating_mul(2).saturating_add(1),
                    data: b"x",
                    flow_length: 1,
                    end_stream: true,
                    frame,
                    file: frame,
                },
            );
        }
        let retained = state
            .http2
            .peek(&client)
            .and_then(|direction| direction.windows.as_ref())
            .map_or(0, |windows| windows.streams.len());
        assert!(
            retained <= MAX_STREAMS,
            "{retained} stream windows retained for {streams} streams"
        );
        // The newest stream still has its debited window.
        let newest = streams
            .saturating_sub(1)
            .saturating_mul(2)
            .saturating_add(1);
        let again = state.http2_data(
            client,
            Http2Data {
                stream_id: newest,
                data: b"y",
                flow_length: 1,
                end_stream: true,
                frame: u64::from(streams).saturating_add(1),
                file: u64::from(streams).saturating_add(1),
            },
        );
        assert_eq!(
            again
                .windows
                .map(|windows| (windows.stream_before, windows.stream_after)),
            Some((65534, 65533))
        );
    }

    #[test]
    fn an_active_stream_keeps_its_window_past_the_cap() {
        let mut state = SessionState::new(64 * 1024 * 1024);
        let (client, _) = keys();
        // Stream 1 carries a long transfer while twice the cap of short
        // streams come and go; the cap drops the stream idle the longest, so
        // stream 1 keeps every debit.
        let others = u32::try_from(MAX_STREAMS).unwrap_or(0).saturating_mul(2);
        let mut frame = 0_u64;
        let mut send = |state: &mut SessionState, stream_id: u32, end_stream: bool| {
            frame = frame.saturating_add(1);
            state.http2_data(
                client,
                Http2Data {
                    stream_id,
                    data: b"x",
                    flow_length: 1,
                    end_stream,
                    frame,
                    file: frame,
                },
            )
        };
        for index in 0..others {
            let _ = send(&mut state, 1, false);
            let _ = send(&mut state, index.saturating_mul(2).saturating_add(3), true);
        }
        let last = send(&mut state, 1, true);
        let debited = i32::try_from(others).unwrap_or(i32::MAX);
        assert_eq!(
            last.windows.map(|windows| windows.stream_before),
            Some(65_535_i32.saturating_sub(debited))
        );
    }
}
