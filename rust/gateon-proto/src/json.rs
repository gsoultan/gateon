// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The JSON of the REST routes.
//!
//! It is protobuf's JSON with two differences the dashboard relies on: a
//! field that holds its default is written out instead of left out, and an
//! enum is its number. [`Message::encode_json`] writes the canonical form,
//! which the Connect calls use, so this one is written from the message's
//! binary form and the compiled `.proto` files.

use std::collections::HashMap;
use std::sync::OnceLock;

use kinetio_http::json::{Error as JsonError, Parser};
use kinetio_http::protobuf::json::JsonValue;
use kinetio_http::protobuf::{DecodeError, Message, Reader, WireType};

/// A message as the REST routes answer it.
///
/// # Errors
/// When the message's type is not one of the `.proto` files', or nests
/// deeper than protobuf allows.
pub fn encode<M: Message>(message: &M) -> Result<Vec<u8>, DecodeError> {
    let schema = schema()?;
    let kind = schema.get(M::TYPE_NAME).ok_or(DecodeError::Key)?;
    let binary = message.encode_to_vec();
    let mut out = Vec::with_capacity(binary.len() * 2 + 64);
    object(&Style { schema, shape: Shape::Rest }, kind, Reader::new(&binary), &mut out)?;
    Ok(out)
}

/// A message as the configuration files hold it: indented, each field by the
/// name the `.proto` files give it.
///
/// A field that holds its default is written too: read over a configuration
/// whose default is something else, a missing `false` would be a `true`.
///
/// # Errors
/// As [`encode`].
pub fn encode_file<M: Message>(message: &M) -> Result<Vec<u8>, DecodeError> {
    let schema = schema()?;
    let kind = schema.get(M::TYPE_NAME).ok_or(DecodeError::Key)?;
    let binary = message.encode_to_vec();
    let mut out = Vec::with_capacity(binary.len() * 2 + 64);
    object(&Style { schema, shape: Shape::File }, kind, Reader::new(&binary), &mut out)?;
    Ok(indent(&out))
}

/// Reads a JSON array of messages.
///
/// # Errors
/// When it is not one, or a message in it is malformed.
pub fn decode_list<M: Message + Default>(text: &[u8]) -> Result<Vec<M>, JsonError> {
    let mut parser = Parser::new(text);
    let list = read_list(&mut parser)?;
    parser.finish()?;
    Ok(list)
}

/// Reads an array of messages that is part of something; `null` is an empty
/// one.
///
/// # Errors
/// As [`decode_list`].
pub fn read_list<M: Message + Default>(parser: &mut Parser<'_>) -> Result<Vec<M>, JsonError> {
    let mut list = Vec::new();
    if parser.parse_null()? {
        return Ok(list);
    }
    let mut array = parser.array()?;
    while array.next(parser)? {
        parser.claim::<M>()?;
        let mut message = M::default();
        message.merge_json(parser)?;
        list.push(message);
    }
    Ok(list)
}

/// The members of an object whose values are text and numbers, as text.
///
/// # Errors
/// When it is not one.
pub fn read_members(text: &[u8]) -> Result<Vec<(String, String)>, JsonError> {
    let mut parser = Parser::new(text);
    let mut members = Vec::new();
    let mut object = parser.object()?;
    while let Some(name) = object.next_key(&mut parser)? {
        parser.claim::<(String, String)>()?;
        let value =
            if parser.peek()? == b'"' { parser.parse_str()?.into_owned() } else { parser.parse_number_text()?.to_owned() };
        members.push((name.into_owned(), value));
    }
    parser.finish()?;
    Ok(members)
}

/// Whether a text is one JSON value and nothing else.
pub fn is_json(text: &[u8]) -> bool {
    let mut parser = Parser::new(text);
    parser.skip_value().and_then(|()| parser.finish()).is_ok()
}

/// An array of messages, each field by the name the `.proto` files give it
/// and only where it holds something. Numbers of 64 bits are numbers.
///
/// This is how the answers that no message describes have messages in them.
///
/// # Errors
/// As [`encode`].
pub fn encode_items<M: Message>(items: &[M]) -> Result<Vec<u8>, DecodeError> {
    let schema = schema()?;
    let kind = schema.get(M::TYPE_NAME).ok_or(DecodeError::Key)?;
    let mut out = vec![b'['];
    for (at, item) in items.iter().enumerate() {
        if at > 0 {
            out.push(b',');
        }
        object(&Style { schema, shape: Shape::Brief }, kind, Reader::new(&item.encode_to_vec()), &mut out)?;
    }
    out.push(b']');
    Ok(out)
}

/// Puts each member and item on a line of its own.
pub fn indent(json: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(json.len() * 2);
    let (mut depth, mut in_text, mut is_escaped) = (0_usize, false, false);
    let line = |out: &mut Vec<u8>, depth: usize| {
        out.push(b'\n');
        out.extend(std::iter::repeat_n(b' ', depth * 2));
    };
    for (i, &byte) in json.iter().enumerate() {
        if in_text {
            out.push(byte);
            in_text = is_escaped || byte != b'"';
            is_escaped = !is_escaped && byte == b'\\';
            continue;
        }
        let is_empty = |close: u8| json.get(i + 1) == Some(&close);
        match byte {
            b'{' | b'[' => {
                out.push(byte);
                depth += 1;
                if !is_empty(byte + 2) {
                    line(&mut out, depth);
                }
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
                if i == 0 || json.get(i - 1) != Some(&(byte - 2)) {
                    line(&mut out, depth);
                }
                out.push(byte);
            }
            b',' => {
                out.push(byte);
                line(&mut out, depth);
            }
            b':' => out.extend_from_slice(b": "),
            _ => {
                in_text = byte == b'"';
                out.push(byte);
            }
        }
    }
    out.push(b'\n');
    out
}

/// Every message of the `.proto` files, by full name.
type Schema = HashMap<String, Kind>;

/// How to write, and of what.
struct Style {
    schema: &'static Schema,
    shape: Shape,
}

#[derive(Clone, Copy, PartialEq)]
enum Shape {
    Rest,
    File,
    Brief,
}

/// One message's fields, in the order they are declared.
#[derive(Debug, Default)]
struct Kind {
    fields: Vec<Field>,
    is_map_entry: bool,
}

#[derive(Debug, Default)]
struct Field {
    number: u32,
    name: String,
    json_name: String,
    repeated: bool,
    /// In a `oneof`, or `optional`: unset is told from default by leaving
    /// the field out.
    presence: bool,
    form: Form,
}

/// How a value is written.
#[derive(Clone, Debug, Default, PartialEq)]
enum Form {
    #[default]
    Text,
    Bytes,
    Bool,
    Double,
    Float,
    /// 32 bits, and enums: a number.
    Int32,
    Uint32,
    /// 64 bits: a string, since JavaScript's numbers hold 53.
    Int64,
    Uint64,
    Sint32,
    Sint64,
    Fixed32,
    Fixed64,
    Sfixed32,
    Sfixed64,
    Message(String),
}

fn schema() -> Result<&'static Schema, DecodeError> {
    static SCHEMA: OnceLock<Result<Schema, DecodeError>> = OnceLock::new();
    SCHEMA.get_or_init(|| read_schema(crate::FILE_DESCRIPTOR_SET)).as_ref().map_err(|e| *e)
}

/// Calls `f` with every length-delimited field of a message, and the value of
/// every varint one.
fn each<'a>(
    mut reader: Reader<'a>,
    mut f: impl FnMut(u32, Result<Reader<'a>, u64>) -> Result<(), DecodeError>,
) -> Result<(), DecodeError> {
    while !reader.is_empty() {
        let (tag, wire) = reader.key()?;
        match wire {
            WireType::Len => f(tag, Ok(reader.nested()?))?,
            WireType::Varint => f(tag, Err(reader.varint()?))?,
            _ => reader.skip(wire)?,
        }
    }
    Ok(())
}

fn text(reader: &Reader<'_>) -> String {
    String::from_utf8_lossy(reader.rest()).into_owned()
}

/// Reads a `google.protobuf.FileDescriptorSet`.
fn read_schema(set: &[u8]) -> Result<Schema, DecodeError> {
    let mut schema = Schema::new();
    each(Reader::new(set), |tag, file| {
        let (1, Ok(file)) = (tag, file) else { return Ok(()) };
        let (mut package, mut messages) = (String::new(), Vec::new());
        each(file, |tag, value| {
            match (tag, value) {
                (2, Ok(name)) => package = text(&name),
                (4, Ok(message)) => messages.push(message),
                _ => {}
            }
            Ok(())
        })?;
        messages.into_iter().try_for_each(|m| read_message(&mut schema, &package, m))
    })?;
    Ok(schema)
}

fn read_message(schema: &mut Schema, scope: &str, message: Reader<'_>) -> Result<(), DecodeError> {
    let (mut name, mut kind, mut nested) = (String::new(), Kind::default(), Vec::new());
    each(message, |tag, value| {
        match (tag, value) {
            (1, Ok(value)) => name = text(&value),
            (2, Ok(field)) => kind.fields.push(read_field(field)?),
            (3, Ok(message)) => nested.push(message),
            (7, Ok(options)) => each(options, |tag, value| {
                kind.is_map_entry |= tag == 7 && value.is_err_and(|set| set != 0);
                Ok(())
            })?,
            _ => {}
        }
        Ok(())
    })?;
    let full = format!("{scope}.{name}");
    nested.into_iter().try_for_each(|m| read_message(schema, &full, m))?;
    schema.insert(full, kind);
    Ok(())
}

fn read_field(field: Reader<'_>) -> Result<Field, DecodeError> {
    let (mut out, mut kind, mut type_name) = (Field::default(), 0, String::new());
    each(field, |tag, value| {
        match (tag, value) {
            (1, Ok(name)) => out.name = text(&name),
            (3, Err(number)) => out.number = u32::try_from(number).unwrap_or_default(),
            (4, Err(label)) => out.repeated = label == 3,
            (5, Err(value)) => kind = value,
            (6, Ok(name)) => type_name = text(&name).trim_start_matches('.').to_owned(),
            (9, Err(_)) => out.presence = true,
            (10, Ok(name)) => out.json_name = text(&name),
            (17, Err(set)) => out.presence |= set != 0,
            _ => {}
        }
        Ok(())
    })?;
    // The numbers of `google.protobuf.FieldDescriptorProto.Type`.
    out.form = match kind {
        1 => Form::Double,
        2 => Form::Float,
        3 => Form::Int64,
        4 => Form::Uint64,
        5 | 14 => Form::Int32,
        6 => Form::Fixed64,
        7 => Form::Fixed32,
        8 => Form::Bool,
        9 => Form::Text,
        11 => Form::Message(type_name),
        12 => Form::Bytes,
        13 => Form::Uint32,
        15 => Form::Sfixed32,
        16 => Form::Sfixed64,
        17 => Form::Sint32,
        18 => Form::Sint64,
        _ => return Err(DecodeError::Key),
    };
    Ok(out)
}

/// One occurrence of a field on the wire.
#[derive(Clone)]
enum Wire<'a> {
    Number(u64),
    Bytes(Reader<'a>),
}

fn object(style: &Style, kind: &Kind, mut reader: Reader<'_>, out: &mut Vec<u8>) -> Result<(), DecodeError> {
    let mut values: HashMap<u32, Vec<Wire<'_>>> = HashMap::new();
    while !reader.is_empty() {
        let (tag, wire) = reader.key()?;
        let value = match wire {
            WireType::Varint => Wire::Number(reader.varint()?),
            WireType::Fixed32 => Wire::Number(u64::from(u32::from_le_bytes(reader.fixed32()?))),
            WireType::Fixed64 => Wire::Number(u64::from_le_bytes(reader.fixed64()?)),
            WireType::Len => Wire::Bytes(reader.nested()?),
            _ => return Err(DecodeError::WireType),
        };
        values.entry(tag).or_default().push(value);
    }
    out.push(b'{');
    let mut first = true;
    for field in &kind.fields {
        let found = values.remove(&field.number).unwrap_or_default();
        let is_unset_message = !field.repeated && matches!(field.form, Form::Message(_));
        if found.is_empty() && (field.presence || style.shape == Shape::Brief || style.shape == Shape::File && is_unset_message) {
            continue;
        }
        if !first {
            out.push(b',');
        }
        first = false;
        (if style.shape == Shape::Rest { &field.json_name } else { &field.name }).put_json(out);
        out.push(b':');
        member(style, field, found, out)?;
    }
    out.push(b'}');
    Ok(())
}

fn member(style: &Style, field: &Field, found: Vec<Wire<'_>>, out: &mut Vec<u8>) -> Result<(), DecodeError> {
    if !field.repeated {
        return match found.into_iter().next_back() {
            Some(value) => single(style, &field.form, value, out),
            None => {
                unset(&field.form, out);
                Ok(())
            }
        };
    }
    if let Form::Message(name) = &field.form
        && let Some(entry) = style.schema.get(name).filter(|k| k.is_map_entry)
    {
        return map(style, entry, found, out);
    }
    out.push(b'[');
    let mut first = true;
    for value in found.into_iter().map(|v| unpack(&field.form, v)).collect::<Result<Vec<_>, _>>()?.into_iter().flatten() {
        if !first {
            out.push(b',');
        }
        first = false;
        single(style, &field.form, value, out)?;
    }
    out.push(b']');
    Ok(())
}

/// Numbers in a list travel in one field.
fn unpack<'a>(form: &Form, value: Wire<'a>) -> Result<Vec<Wire<'a>>, DecodeError> {
    let Wire::Bytes(mut packed) = value else { return Ok(vec![value]) };
    if matches!(form, Form::Text | Form::Bytes | Form::Message(_)) {
        return Ok(vec![Wire::Bytes(packed)]);
    }
    let mut out = Vec::new();
    while !packed.is_empty() {
        out.push(Wire::Number(match form {
            Form::Double | Form::Fixed64 | Form::Sfixed64 => u64::from_le_bytes(packed.fixed64()?),
            Form::Float | Form::Fixed32 | Form::Sfixed32 => u64::from(u32::from_le_bytes(packed.fixed32()?)),
            _ => packed.varint()?,
        }));
    }
    Ok(out)
}

fn map(style: &Style, entry: &Kind, found: Vec<Wire<'_>>, out: &mut Vec<u8>) -> Result<(), DecodeError> {
    let [key, value] = entry.fields.as_slice() else { return Err(DecodeError::Key) };
    out.push(b'{');
    let mut first = true;
    for pair in found {
        let Wire::Bytes(mut pair) = pair else { return Err(DecodeError::WireType) };
        let (mut name, mut held) = (None, None);
        while !pair.is_empty() {
            let (tag, wire) = pair.key()?;
            let part = match wire {
                WireType::Varint => Wire::Number(pair.varint()?),
                WireType::Fixed32 => Wire::Number(u64::from(u32::from_le_bytes(pair.fixed32()?))),
                WireType::Fixed64 => Wire::Number(u64::from_le_bytes(pair.fixed64()?)),
                WireType::Len => Wire::Bytes(pair.nested()?),
                _ => return Err(DecodeError::WireType),
            };
            if tag == key.number { name = Some(part) } else { held = Some(part) }
        }
        if !first {
            out.push(b',');
        }
        first = false;
        let mut written = Vec::new();
        match name {
            Some(name) => single(style, &key.form, name, &mut written)?,
            None => unset(&key.form, &mut written),
        }
        // A key is a string, whatever its type.
        if written.first() == Some(&b'"') {
            out.append(&mut written);
        } else {
            out.push(b'"');
            out.append(&mut written);
            out.push(b'"');
        }
        out.push(b':');
        match (held, &value.form) {
            (Some(held), form) => single(style, form, held, out)?,
            (None, Form::Message(name)) => object(style, style.schema.get(name).ok_or(DecodeError::Key)?, Reader::new(&[]), out)?,
            (None, form) => unset(form, out),
        }
    }
    out.push(b'}');
    Ok(())
}

/// What a field that is not set is written as.
fn unset(form: &Form, out: &mut Vec<u8>) {
    out.extend_from_slice(match form {
        Form::Text | Form::Bytes => b"\"\"",
        Form::Bool => b"false",
        Form::Int64 | Form::Uint64 | Form::Sint64 | Form::Fixed64 | Form::Sfixed64 => b"\"0\"",
        Form::Message(_) => b"null",
        _ => b"0",
    });
}

#[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap, clippy::cast_sign_loss)]
fn single(style: &Style, form: &Form, value: Wire<'_>, out: &mut Vec<u8>) -> Result<(), DecodeError> {
    match (form, value) {
        (Form::Text, Wire::Bytes(v)) => std::str::from_utf8(v.rest()).map_err(|_| DecodeError::Utf8)?.to_owned().put_json(out),
        (Form::Bytes, Wire::Bytes(v)) => v.rest().to_vec().put_json(out),
        (Form::Message(name), Wire::Bytes(v)) => object(style, style.schema.get(name).ok_or(DecodeError::Key)?, v, out)?,
        (Form::Bool, Wire::Number(n)) => (n != 0).put_json(out),
        (Form::Double, Wire::Number(n)) => f64::from_bits(n).put_json(out),
        (Form::Float, Wire::Number(n)) => f32::from_bits(n as u32).put_json(out),
        // A negative one is ten bytes on the wire; its low half is the value.
        (Form::Int32 | Form::Sfixed32, Wire::Number(n)) => (n as i32).put_json(out),
        (Form::Uint32 | Form::Fixed32, Wire::Number(n)) => (n as u32).put_json(out),
        (Form::Int64 | Form::Sfixed64, Wire::Number(n)) if style.shape == Shape::Brief => {
            out.extend_from_slice((n as i64).to_string().as_bytes());
        }
        (Form::Uint64 | Form::Fixed64, Wire::Number(n)) if style.shape == Shape::Brief => {
            out.extend_from_slice(n.to_string().as_bytes());
        }
        (Form::Int64 | Form::Sfixed64, Wire::Number(n)) => (n as i64).put_json(out),
        (Form::Uint64 | Form::Fixed64, Wire::Number(n)) => n.put_json(out),
        (Form::Sint32, Wire::Number(n)) => (zigzag(n) as i32).put_json(out),
        (Form::Sint64, Wire::Number(n)) => zigzag(n).put_json(out),
        _ => return Err(DecodeError::WireType),
    }
    Ok(())
}

#[allow(clippy::cast_possible_wrap)]
fn zigzag(n: u64) -> i64 {
    (n >> 1) as i64 ^ -((n & 1) as i64)
}
