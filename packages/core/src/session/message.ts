// The messages a session's frames carry, from the engine's docs/spec/session.md, "Messages",
// matching its SessionRequest and SessionResponse: one API request or its response, so any
// operation of the API travels unchanged. Encoders return null for a message that breaks a rule;
// decoders are strict and return null for anything else.
import { copyBytes, Reader, Writer } from '../bytes';

export interface SessionRequest {
  /** 1 to 16 bytes, each A to Z. */
  readonly method: string;
  /** The path and query: "/" then bytes 0x21 to 0x7E. */
  readonly path: string;
  /** Null for none, and then the body is empty; otherwise 1 to 255 bytes, each 0x20 to 0x7E. */
  readonly contentType: string | null;
  readonly body: Uint8Array;
}

export interface SessionResponse {
  /** 100 to 599. */
  readonly status: number;
  /** As a request's. */
  readonly contentType: string | null;
  readonly body: Uint8Array;
}

const MAX_METHOD_LENGTH = 16;
const MAX_CONTENT_TYPE_LENGTH = 255;
const MIN_STATUS = 100;
const MAX_STATUS = 599;

/**
 * `short(method) || long(path) || short(content type) || long(body)`, or null when a field breaks
 * its rule. Throws TypeError for fields of the wrong type.
 */
export function encodeSessionRequest(request: SessionRequest): Uint8Array<ArrayBuffer> | null {
  const method = asciiField(request.method, 'request: method');
  const path = asciiField(request.path, 'request: path');
  const body = copyBytes(request.body, 'request: body');
  const contentType = contentTypeField(request.contentType, body, 'request');
  if (!isMethod(method) || !isPath(path) || !contentType) return null;
  return new Writer().short(method).long(path).short(contentType).long(body).toBytes();
}

/** The request `data` encodes, or null unless it is exactly one request that keeps every rule. */
export function decodeSessionRequest(data: Uint8Array): SessionRequest | null {
  return decode(data, (reader) => {
    const method = reader.short();
    const path = reader.long();
    const contentType = reader.short();
    const body = reader.long();
    if (!reader.atEnd || !isMethod(method) || !isPath(path)) return null;
    if (!isContentTypeField(contentType, body)) return null;
    return {
      method: asciiString(method),
      path: asciiString(path),
      contentType: contentType.length === 0 ? null : asciiString(contentType),
      body,
    };
  });
}

/**
 * `u16 status || short(content type) || long(body)`, or null when a field breaks its rule. Throws
 * TypeError for fields of the wrong type.
 */
export function encodeSessionResponse(response: SessionResponse): Uint8Array<ArrayBuffer> | null {
  if (typeof response.status !== 'number') throw new TypeError('response: status is not a number');
  const body = copyBytes(response.body, 'response: body');
  const contentType = contentTypeField(response.contentType, body, 'response');
  if (!isStatus(response.status) || !contentType) return null;
  return new Writer().u16(response.status).short(contentType).long(body).toBytes();
}

/** The response `data` encodes, or null unless it is exactly one response that keeps every rule. */
export function decodeSessionResponse(data: Uint8Array): SessionResponse | null {
  return decode(data, (reader) => {
    const status = reader.u16();
    const contentType = reader.short();
    const body = reader.long();
    if (!reader.atEnd || !isStatus(status) || !isContentTypeField(contentType, body)) return null;
    return {
      status,
      contentType: contentType.length === 0 ? null : asciiString(contentType),
      body,
    };
  });
}

class Truncated extends Error {}

function decode<T>(data: Uint8Array, read: (reader: Reader) => T | null): T | null {
  try {
    return read(new Reader(copyBytes(data, 'session message'), () => new Truncated()));
  } catch (error) {
    if (error instanceof Truncated) return null;
    throw error;
  }
}

function isMethod(bytes: Uint8Array): boolean {
  return (
    bytes.length >= 1 &&
    bytes.length <= MAX_METHOD_LENGTH &&
    bytes.every((byte) => byte >= 0x41 && byte <= 0x5a)
  );
}

function isPath(bytes: Uint8Array): boolean {
  return bytes[0] === 0x2f && bytes.every((byte) => byte >= 0x21 && byte <= 0x7e);
}

function isContentType(bytes: Uint8Array): boolean {
  return (
    bytes.length >= 1 &&
    bytes.length <= MAX_CONTENT_TYPE_LENGTH &&
    bytes.every((byte) => byte >= 0x20 && byte <= 0x7e)
  );
}

/** An empty field, meaning none, holds only with an empty body. */
function isContentTypeField(bytes: Uint8Array, body: Uint8Array): boolean {
  return bytes.length === 0 ? body.length === 0 : isContentType(bytes);
}

function isStatus(status: number): boolean {
  return Number.isInteger(status) && status >= MIN_STATUS && status <= MAX_STATUS;
}

/** The field's bytes, empty for none, or null when it breaks the rule. */
function contentTypeField(
  contentType: string | null,
  body: Uint8Array,
  name: string,
): Uint8Array | null {
  if (contentType === null) return body.length === 0 ? new Uint8Array(0) : null;
  const bytes = asciiField(contentType, `${name}: content type`);
  return isContentType(bytes) ? bytes : null;
}

/**
 * The string's UTF-16 code units as bytes, with any unit above 0x7E written as 0xFF so that no
 * rule takes it: every rule here allows ASCII alone, one byte per code unit.
 */
function asciiField(text: string, name: string): Uint8Array {
  if (typeof text !== 'string') throw new TypeError(`${name} is not a string`);
  const bytes = new Uint8Array(text.length);
  for (let index = 0; index < text.length; index++) {
    const unit = text.charCodeAt(index);
    bytes[index] = unit <= 0x7e ? unit : 0xff;
  }
  return bytes;
}

/** ASCII bytes as a string, in chunks, since a path can take megabytes. */
function asciiString(bytes: Uint8Array): string {
  let text = '';
  for (let offset = 0; offset < bytes.length; offset += 8192) {
    text += String.fromCharCode(...bytes.subarray(offset, offset + 8192));
  }
  return text;
}
