//! pcapng writer.
//!
//! One little-endian section is emitted. Section, interface and packet
//! options keep their source order; unknown options never reach this writer.
//! Later source sections are merged: their options are dropped and their
//! interfaces are appended with global ids.

use std::io::Write;

use super::options;
use super::sink::Output;
use super::{PacketRecord, WriteError};
use crate::capture::pcapng::{EPB_TYPE, IDB_TYPE, NRB_TYPE, SHB_TYPE, SPB_TYPE, block_limit};
use crate::capture::{
    InterfaceInfo, InterfaceOption, MAX_FRAME_SIZE, SectionInfo, TimestampResolution,
};

const LINKTYPE_ERF: u32 = 197;
const SNAP_LEN: u32 = 262_144;

pub(crate) struct Writer<W: Write> {
    out: Output<W>,
    application: String,
    capture_comments: Vec<String>,
    section: Option<SectionInfo>,
    interfaces: usize,
    opened: bool,
}

impl<W: Write> Writer<W> {
    pub(crate) fn new(out: Output<W>, application: &str, capture_comments: &[String]) -> Self {
        Self {
            out,
            application: application.to_string(),
            capture_comments: capture_comments.to_vec(),
            section: None,
            interfaces: 0,
            opened: false,
        }
    }

    pub(crate) fn observe_section(&mut self, section: &SectionInfo) -> Result<(), WriteError> {
        if self.opened {
            // Only the first section header survives a merge, so only its
            // options are kept.
            return Ok(());
        }
        self.section = Some(section.clone());
        self.open()
    }

    pub(crate) fn observe_interface(
        &mut self,
        interface: &InterfaceInfo,
    ) -> Result<(), WriteError> {
        self.open()?;
        self.write_interface(interface)?;
        self.interfaces = self.interfaces.saturating_add(1);
        Ok(())
    }

    pub(crate) fn observe_name_resolution(&mut self, body: &[u8]) -> Result<(), WriteError> {
        self.open()?;
        write_block(&mut self.out, NRB_TYPE, body, &[], &[])
    }

    /// Open the output eagerly, as a live capture does after its devices and
    /// filters are ready.
    pub(crate) fn open_live(&mut self, interfaces: &[InterfaceInfo]) -> Result<(), WriteError> {
        self.open()?;
        for interface in interfaces {
            self.write_interface(interface)?;
            self.interfaces = self.interfaces.saturating_add(1);
        }
        Ok(())
    }

    pub(crate) fn write_packet(&mut self, record: &PacketRecord<'_>) -> Result<(), WriteError> {
        if record.timestamp.is_some() && record.timestamp_units.is_none() {
            return Err(WriteError::MissingTimestampUnits);
        }
        let captured_len = record.captured_len(MAX_FRAME_SIZE)?;
        self.open()?;
        let known = usize::try_from(record.interface).is_ok_and(|index| index < self.interfaces);
        if !known {
            return Err(WriteError::InvalidInterface(record.interface));
        }

        // A simple block implies interface zero and has no captured-length
        // field. Use an enhanced block to preserve a different interface or
        // a truncated capture (draft-ietf-opsawg-pcapng sections 4.3-4.4).
        if record.timestamp_units.is_none() && record.interface == 0 {
            if captured_len > record.original_len {
                return Err(WriteError::InvalidBlock(
                    "simple packet data is longer than the original packet",
                ));
            }
            if captured_len == record.original_len {
                return write_block(
                    &mut self.out,
                    SPB_TYPE,
                    &record.original_len.to_le_bytes(),
                    record.captured,
                    &[],
                );
            }
        }
        let units = record.timestamp_units.unwrap_or(0);
        let header = [
            record.interface,
            (units >> 32) as u32,
            units as u32,
            captured_len,
            record.original_len,
        ]
        .map(u32::to_le_bytes);
        let mut options = Vec::new();
        options::push_packet(&mut options, &record.options.options)?;
        let space = MAX_FRAME_SIZE - record.captured.len().next_multiple_of(4) + 4;
        if options.len() > space && record.options.drop_count().is_none() {
            return Err(WriteError::InvalidBlock("a pcapng block is too large"));
        }
        write_block(
            &mut self.out,
            EPB_TYPE,
            header.as_flattened(),
            record.captured,
            &options,
        )
    }

    pub(crate) fn finish(&mut self) -> Result<(), WriteError> {
        if !self.opened {
            self.open()?;
            if self.interfaces == 0 {
                // An empty source has no section and no interface, but the
                // output still gets one ERF interface with a nanosecond
                // resolution before finishing.
                self.write_interface(&InterfaceInfo {
                    global_index: 0,
                    link_type: LINKTYPE_ERF,
                    snap_len: SNAP_LEN,
                    options: vec![InterfaceOption::TimestampResolution(
                        TimestampResolution::PowerOfTen(9),
                    )],
                })?;
                self.interfaces = 1;
            }
        }
        self.out.finish()
    }

    pub(crate) fn logical_bytes(&self) -> u64 {
        self.out.logical_bytes()
    }

    pub(crate) fn flush(&mut self) -> Result<(), WriteError> {
        self.out.flush()
    }

    pub(crate) fn into_output(self) -> Output<W> {
        self.out
    }

    fn open(&mut self) -> Result<(), WriteError> {
        if self.opened {
            return Ok(());
        }
        let mut body = Vec::with_capacity(32);
        body.extend_from_slice(&0x1a2b_3c4d_u32.to_le_bytes());
        body.extend_from_slice(&1_u16.to_le_bytes());
        body.extend_from_slice(&0_u16.to_le_bytes());
        body.extend_from_slice(&(-1_i64).to_le_bytes());
        let empty = SectionInfo {
            number: 0,
            options: Vec::new(),
        };
        let section = self.section.as_ref().unwrap_or(&empty);
        options::push_section(
            &mut body,
            &section.options,
            &self.application,
            &self.capture_comments,
        )?;
        write_block(&mut self.out, SHB_TYPE, &body, &[], &[])?;
        self.opened = true;
        self.section = None;
        Ok(())
    }

    fn write_interface(&mut self, interface: &InterfaceInfo) -> Result<(), WriteError> {
        let link_type =
            u16::try_from(interface.link_type).map_err(|_| WriteError::LinkTypeTooLarge {
                link_type: interface.link_type,
            })?;
        let mut body = Vec::with_capacity(32);
        body.extend_from_slice(&link_type.to_le_bytes());
        body.extend_from_slice(&0_u16.to_le_bytes());
        body.extend_from_slice(&interface.snap_len.to_le_bytes());
        options::push_interface(&mut body, &interface.options)?;
        write_block(&mut self.out, IDB_TYPE, &body, &[], &[])
    }
}

fn write_block<W: Write>(
    out: &mut Output<W>,
    block_type: u32,
    fields: &[u8],
    packet: &[u8],
    options: &[u8],
) -> Result<(), WriteError> {
    if !fields.len().is_multiple_of(4) {
        return Err(WriteError::InvalidBlock(
            "a pcapng block body is not 4-byte aligned",
        ));
    }
    let padded = packet.len().next_multiple_of(4);
    let total = fields
        .len()
        .checked_add(padded)
        .and_then(|n| n.checked_add(options.len()))
        .and_then(|n| n.checked_add(12))
        .filter(|length| *length <= block_limit(block_type))
        .and_then(|length| u32::try_from(length).ok())
        .ok_or(WriteError::InvalidBlock("a pcapng block is too large"))?;
    let header = [block_type, total].map(u32::to_le_bytes);
    let padding = [0; 3]
        .get(..padded - packet.len())
        .ok_or(WriteError::InvalidBlock("invalid packet padding"))?;
    out.write_slices([
        header.as_flattened(),
        fields,
        packet,
        padding,
        options,
        &total.to_le_bytes(),
    ])
}
