// Strict I-JSON for signed bodies, from the engine's docs/spec/roster.md and session.md, matching
// its StrictJSON and StrictJSONBody. The scan checks the exact bytes against RFC 8259 and the
// I-JSON rule (RFC 7493 section 2.3) that no object has two members of one name, without relying
// on JSON.parse's handling of duplicates, which keeps the last. Signed bodies also have ASCII
// member names and integer numbers only, so a decoder never reads 1.0 or 1e0 as the integer 1.
// Values are decoded afterwards from the same bytes.
import { concatBytes, fromBase64Strict } from '../bytes';

/** Why a signed JSON body was refused; stable, and the roster's reasons too. */
export const strictJsonBodyReasons = [
  'malformed_body',
  'duplicate_member_name',
  'non_ascii_member_name',
  'non_integer_number',
  /** A member the body's type does not define. */
  'unknown_field',
] as const;

export type StrictJsonBodyReason = (typeof strictJsonBodyReasons)[number];

export class StrictJsonBodyRejection extends Error {
  readonly reason: StrictJsonBodyReason;

  constructor(reason: StrictJsonBodyReason, options?: ErrorOptions) {
    super(`signed body: ${reason}`, options);
    this.name = 'StrictJsonBodyRejection';
    this.reason = reason;
  }
}

/** What the scan found wrong: the first problem in document order. */
export type StrictJsonProblem =
  /** Not JSON text: grammar, encoding (invalid UTF-8, an unpaired surrogate, a byte-order mark) or nesting deeper than 64. */
  | 'malformed'
  | 'duplicate_member_name'
  /** A member name, its escapes resolved, has a character outside ASCII. */
  | 'non_ascii_member_name'
  /** A number has a fraction or an exponent. */
  | 'non_integer_number';

export class StrictJsonScanError extends Error {
  readonly problem: StrictJsonProblem;

  constructor(problem: StrictJsonProblem) {
    super(`strict JSON: ${problem}`);
    this.name = 'StrictJsonScanError';
    this.problem = problem;
  }
}

/**
 * A member of the top-level object: its name with escapes resolved, and the span of the bytes from
 * the name's opening quote to the end of its value, exactly as they stand, so `{` and the spans
 * joined by `,` and `}` are JSON text of those members alone.
 */
export interface StrictJsonMember {
  readonly name: string;
  readonly start: number;
  readonly end: number;
}

export const MAXIMUM_DEPTH = 64;

const QUOTE = 0x22;
const BACKSLASH = 0x5c;
const SIMPLE_ESCAPES: ReadonlyMap<number, number> = new Map([
  [0x22, 0x22],
  [0x5c, 0x5c],
  [0x2f, 0x2f],
  [0x62, 0x08],
  [0x66, 0x0c],
  [0x6e, 0x0a],
  [0x72, 0x0d],
  [0x74, 0x09],
]);

/**
 * Scans `bytes` as one JSON text and answers the top-level object's members in order, or null when
 * the text is valid but not an object. Throws StrictJsonScanError at the first problem.
 */
export function scanStrictJson(bytes: Uint8Array): StrictJsonMember[] | null {
  const scanner = new Scanner(bytes);
  scanner.skipWhitespace();
  scanner.value(0);
  scanner.skipWhitespace();
  if (!scanner.atEnd) throw new StrictJsonScanError('malformed');
  return scanner.topLevelMembers;
}

class Scanner {
  readonly #bytes: Uint8Array;
  #index = 0;
  /** Set once the top-level value is an object; only that object is at depth 1. */
  topLevelMembers: StrictJsonMember[] | null = null;

  constructor(bytes: Uint8Array) {
    this.#bytes = bytes;
  }

  get atEnd(): boolean {
    return this.#index === this.#bytes.length;
  }

  /** A method, not a getter, so a check of one byte does not narrow the next. */
  #peek(): number | undefined {
    return this.#bytes[this.#index];
  }

  skipWhitespace(): void {
    for (;;) {
      const byte = this.#peek();
      if (byte !== 0x20 && byte !== 0x09 && byte !== 0x0a && byte !== 0x0d) return;
      this.#index++;
    }
  }

  value(depth: number): void {
    const byte = this.#peek();
    if (byte === 0x7b) this.#object(depth + 1);
    else if (byte === 0x5b) this.#array(depth + 1);
    else if (byte === QUOTE) this.#string();
    else if (byte === 0x74) this.#literal('true');
    else if (byte === 0x66) this.#literal('false');
    else if (byte === 0x6e) this.#literal('null');
    else if (byte === 0x2d || isDigit(byte)) this.#number();
    else throw malformed();
  }

  #object(depth: number): void {
    if (depth > MAXIMUM_DEPTH) throw malformed();
    this.#index++;
    if (depth === 1) this.topLevelMembers = [];
    this.skipWhitespace();
    if (this.#peek() === 0x7d) {
      this.#index++;
      return;
    }
    const names = new Set<string>();
    for (;;) {
      this.skipWhitespace();
      if (this.#peek() !== QUOTE) throw malformed();
      const start = this.#index;
      const name = this.#string();
      if (name.some((byte) => byte >= 0x80)) {
        throw new StrictJsonScanError('non_ascii_member_name');
      }
      const text = name.reduce((joined, byte) => joined + String.fromCharCode(byte), '');
      if (names.has(text)) throw new StrictJsonScanError('duplicate_member_name');
      names.add(text);
      this.skipWhitespace();
      this.#expect(0x3a);
      this.skipWhitespace();
      this.value(depth);
      if (depth === 1) this.topLevelMembers?.push({ name: text, start, end: this.#index });
      this.skipWhitespace();
      if (this.#peek() === 0x2c) {
        this.#index++;
        continue;
      }
      this.#expect(0x7d);
      return;
    }
  }

  #array(depth: number): void {
    if (depth > MAXIMUM_DEPTH) throw malformed();
    this.#index++;
    this.skipWhitespace();
    if (this.#peek() === 0x5d) {
      this.#index++;
      return;
    }
    for (;;) {
      this.skipWhitespace();
      this.value(depth);
      this.skipWhitespace();
      if (this.#peek() === 0x2c) {
        this.#index++;
        continue;
      }
      this.#expect(0x5d);
      return;
    }
  }

  /** The string's value as UTF-8 bytes, escapes resolved, so differently escaped names compare equal. */
  #string(): number[] {
    this.#index++;
    const value: number[] = [];
    for (;;) {
      const byte = this.#peek();
      if (byte === undefined || byte < 0x20) throw malformed();
      this.#index++;
      if (byte === QUOTE) {
        // As the engine, which validates the whole value once it closes.
        if (!isWellFormedUtf8(value)) throw malformed();
        return value;
      }
      if (byte === BACKSLASH) this.#escape(value);
      else value.push(byte);
    }
  }

  #escape(value: number[]): void {
    const byte = this.#peek();
    if (byte === undefined) throw malformed();
    this.#index++;
    const replacement = SIMPLE_ESCAPES.get(byte);
    if (replacement !== undefined) {
      value.push(replacement);
      return;
    }
    if (byte !== 0x75) throw malformed();
    let scalar = this.#hexUnit();
    if (scalar >= 0xd800 && scalar <= 0xdbff) {
      if (this.#peek() !== BACKSLASH) throw malformed();
      this.#index++;
      if (this.#peek() !== 0x75) throw malformed();
      this.#index++;
      const low = this.#hexUnit();
      if (low < 0xdc00 || low > 0xdfff) throw malformed();
      scalar = 0x10000 + ((scalar - 0xd800) << 10) + (low - 0xdc00);
    } else if (scalar >= 0xdc00 && scalar <= 0xdfff) {
      // A low surrogate alone is no scalar value.
      throw malformed();
    }
    value.push(...utf8Of(scalar));
  }

  #hexUnit(): number {
    let unit = 0;
    for (let index = 0; index < 4; index++) {
      const digit = hexValue(this.#peek());
      if (digit === undefined) throw malformed();
      unit = (unit << 4) | digit;
      this.#index++;
    }
    return unit;
  }

  /** -? (0 | [1-9][0-9]*) (. [0-9]+)? ([eE] [+-]? [0-9]+)? */
  #number(): void {
    if (this.#peek() === 0x2d) this.#index++;
    if (this.#peek() === 0x30) this.#index++;
    else if (this.#digits() === 0) throw malformed();
    let isInteger = true;
    if (this.#peek() === 0x2e) {
      this.#index++;
      if (this.#digits() === 0) throw malformed();
      isInteger = false;
    }
    if (this.#peek() === 0x65 || this.#peek() === 0x45) {
      this.#index++;
      if (this.#peek() === 0x2b || this.#peek() === 0x2d) this.#index++;
      if (this.#digits() === 0) throw malformed();
      isInteger = false;
    }
    if (!isInteger) throw new StrictJsonScanError('non_integer_number');
  }

  #digits(): number {
    const start = this.#index;
    while (isDigit(this.#peek())) this.#index++;
    return this.#index - start;
  }

  #literal(word: string): void {
    for (let index = 0; index < word.length; index++) this.#expect(word.charCodeAt(index));
  }

  #expect(byte: number): void {
    if (this.#peek() !== byte) throw malformed();
    this.#index++;
  }
}

const malformed = () => new StrictJsonScanError('malformed');
const isDigit = (byte: number | undefined) => byte !== undefined && byte >= 0x30 && byte <= 0x39;

function hexValue(byte: number | undefined): number | undefined {
  if (byte === undefined) return undefined;
  if (byte >= 0x30 && byte <= 0x39) return byte - 0x30;
  if (byte >= 0x41 && byte <= 0x46) return byte - 0x37;
  if (byte >= 0x61 && byte <= 0x66) return byte - 0x57;
  return undefined;
}

function utf8Of(scalar: number): number[] {
  if (scalar < 0x80) return [scalar];
  if (scalar < 0x800) return [0xc0 | (scalar >> 6), 0x80 | (scalar & 0x3f)];
  if (scalar < 0x10000) {
    return [0xe0 | (scalar >> 12), 0x80 | ((scalar >> 6) & 0x3f), 0x80 | (scalar & 0x3f)];
  }
  return [
    0xf0 | (scalar >> 18),
    0x80 | ((scalar >> 12) & 0x3f),
    0x80 | ((scalar >> 6) & 0x3f),
    0x80 | (scalar & 0x3f),
  ];
}

/** Well-formed UTF-8 (Unicode table 3-7): no overlong form, surrogate or scalar past U+10FFFF. */
function isWellFormedUtf8(bytes: ArrayLike<number>): boolean {
  let index = 0;
  const continuation = (low = 0x80, high = 0xbf) => {
    const byte = bytes[index++];
    return byte !== undefined && byte >= low && byte <= high;
  };
  while (index < bytes.length) {
    const lead = bytes[index++] ?? 0;
    if (lead < 0x80) continue;
    let ok: boolean;
    if (lead >= 0xc2 && lead <= 0xdf) ok = continuation();
    else if (lead === 0xe0) ok = continuation(0xa0) && continuation();
    else if (lead === 0xed) ok = continuation(0x80, 0x9f) && continuation();
    else if (lead >= 0xe1 && lead <= 0xef) ok = continuation() && continuation();
    else if (lead === 0xf0) ok = continuation(0x90) && continuation() && continuation();
    else if (lead === 0xf4) ok = continuation(0x80, 0x8f) && continuation() && continuation();
    else if (lead >= 0xf1 && lead <= 0xf3) ok = continuation() && continuation() && continuation();
    else ok = false;
    if (!ok) return false;
  }
  return true;
}

/** The text `bytes` hold, when they are well-formed UTF-8; null otherwise. */
export function utf8Text(bytes: Uint8Array): string | null {
  return isWellFormedUtf8(bytes) ? decodeUtf8(bytes) : null;
}

/** Text of well-formed UTF-8, which the scan has checked. */
function decodeUtf8(bytes: Uint8Array): string {
  let text = '';
  for (let index = 0; index < bytes.length;) {
    const lead = bytes[index] ?? 0;
    const count = lead < 0x80 ? 1 : lead < 0xe0 ? 2 : lead < 0xf0 ? 3 : 4;
    let scalar = count === 1 ? lead : lead & (0xff >> (count + 1));
    for (let next = 1; next < count; next++)
      scalar = (scalar << 6) | ((bytes[index + next] ?? 0) & 0x3f);
    text += String.fromCodePoint(scalar);
    index += count;
  }
  return text;
}

/** A string; bytes, as canonical base64 in one; or an integer JavaScript holds exactly. */
export type MemberKind = 'string' | 'bytes' | 'integer';

type MemberValue<K extends MemberKind> = K extends 'bytes'
  ? Uint8Array<ArrayBuffer>
  : K extends 'integer'
    ? number
    : string;

type Members = Record<string, MemberKind>;

export interface BodySchema<
  Required extends Members,
  Optional extends Members = Record<never, MemberKind>,
> {
  /** Each must be present, not null, and of its kind. */
  readonly required: Required;
  /** Each may be omitted, but never null: when present it must be of its kind. */
  readonly optional?: Optional;
  /**
   * A member of any other name: refused as unknown_field, the rule of every signed body but the
   * session accept's; or ignored, for a body whose spec makes every such member advisory. An
   * ignored member is still scanned, but never parsed, so an integer of any size in it is taken.
   */
  readonly unknown: 'refused' | 'ignored';
}

export type DecodedBody<
  Required extends Members,
  Optional extends Members = Record<never, MemberKind>,
> = {
  readonly [Name in keyof Required]: MemberValue<Required[Name]>;
} & { readonly [Name in keyof Optional]?: MemberValue<Optional[Name]> };

/**
 * Decodes a signed body under the rules signed JSON has, as the engine's StrictJSONBody does: the
 * scan first, on the exact bytes; then each known member, matched by its name with escapes
 * resolved, which is malformed_body when it is of the wrong kind (bytes that are not canonical
 * base64 and integers beyond 2^53 - 1 either way included) or, if required, missing or null; then
 * a null optional member, which is unknown_field since an optional member is omitted, never null;
 * then any other member, as the schema says. Throws StrictJsonBodyRejection.
 */
export function decodeBody<
  Required extends Members,
  Optional extends Members = Record<never, MemberKind>,
>(body: Uint8Array, schema: BodySchema<Required, Optional>): DecodedBody<Required, Optional> {
  let members: StrictJsonMember[] | null;
  try {
    members = scanStrictJson(body);
  } catch (error) {
    if (!(error instanceof StrictJsonScanError)) throw error;
    throw new StrictJsonBodyRejection(
      error.problem === 'malformed' ? 'malformed_body' : error.problem,
    );
  }
  if (!members) throw new StrictJsonBodyRejection('malformed_body');
  const optional: Members = schema.optional ?? {};
  const required = Object.keys(schema.required);
  const known = [...required, ...Object.keys(optional)];
  const parsed = parseObject(
    schema.unknown === 'ignored' ? keptMembers(body, members, new Set(known)) : body,
  );
  const decoded: Record<string, string | number | Uint8Array> = {};
  let nullOptional = false;
  for (const name of known) {
    const value = Object.hasOwn(parsed, name) ? parsed[name] : undefined;
    const kind = schema.required[name] ?? optional[name];
    if (kind === undefined) continue;
    if (!required.includes(name) && (value === undefined || value === null)) {
      nullOptional ||= value === null;
      continue;
    }
    decoded[name] = memberValue(kind, value);
  }
  if (nullOptional) throw new StrictJsonBodyRejection('unknown_field');
  if (schema.unknown === 'refused' && members.some((member) => !known.includes(member.name))) {
    throw new StrictJsonBodyRejection('unknown_field');
  }
  return decoded as DecodedBody<Required, Optional>;
}

/** A known member's value, of `kind`; malformed_body otherwise. */
function memberValue(kind: MemberKind, value: unknown): string | number | Uint8Array {
  if (kind === 'integer') {
    // The scan took no fraction or exponent; one too large to hold exactly is refused. -0 is 0.
    if (!Number.isSafeInteger(value)) throw new StrictJsonBodyRejection('malformed_body');
    return (value as number) + 0;
  }
  if (typeof value !== 'string') throw new StrictJsonBodyRejection('malformed_body');
  if (kind === 'string') return value;
  const bytes = fromBase64Strict(value);
  if (!bytes) throw new StrictJsonBodyRejection('malformed_body');
  return bytes;
}

/** `{`, the spans of the members named in `known`, joined by `,`, and `}`, cut from `body`. */
function keptMembers(
  body: Uint8Array,
  members: readonly StrictJsonMember[],
  known: ReadonlySet<string>,
): Uint8Array {
  const kept = members.filter(({ name }) => known.has(name));
  const parts = kept.flatMap(({ start, end }, index) => [
    index === 0 ? OPEN_BRACE : COMMA,
    body.subarray(start, end),
  ]);
  return concatBytes(...(parts.length === 0 ? [OPEN_BRACE] : parts), CLOSE_BRACE);
}

const OPEN_BRACE = Uint8Array.of(0x7b);
const COMMA = Uint8Array.of(0x2c);
const CLOSE_BRACE = Uint8Array.of(0x7d);

/** JSON text the scan passed, parsed: always an object here, since the scan found one. */
function parseObject(text: Uint8Array): Record<string, unknown> {
  return JSON.parse(decodeUtf8(text)) as Record<string, unknown>;
}
