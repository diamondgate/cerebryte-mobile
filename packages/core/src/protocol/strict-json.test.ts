import { describe, expect, it } from 'vitest';
import { toBase64 } from '../bytes';
import {
  decodeBody,
  MAXIMUM_DEPTH,
  scanStrictJson,
  StrictJsonBodyRejection,
  StrictJsonScanError,
} from './strict-json';

/** Each character as one byte, so a test can write any byte string. */
const raw = (text: string) => Uint8Array.from(text, (c) => c.charCodeAt(0));
/** UTF-8, written out, as the core has no TextEncoder in its types. */
const utf8 = (text: string) =>
  Uint8Array.from(
    Array.from(text).flatMap((character) => {
      const scalar = character.codePointAt(0) ?? 0;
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
    }),
  );

function problem(bytes: Uint8Array): string {
  try {
    scanStrictJson(bytes);
    return 'ok';
  } catch (error) {
    if (error instanceof StrictJsonScanError) return error.problem;
    throw error;
  }
}

describe('scanStrictJson', () => {
  it.each([
    'true',
    'false',
    'null',
    '0',
    '-0',
    '12345678901234567890123456789012345678901234567890',
    '"text"',
    '[]',
    '{}',
    ' \t\r\n{ "a" : [ 1 , { "b" : null } ] } \n',
    '"\\" \\\\ \\/ \\b \\f \\n \\r \\t \\u00e9 \\uD83D\\uDE00"',
    '"\\u0000"',
  ])('takes %s', (text) => {
    expect(problem(raw(text))).toBe('ok');
  });

  it('takes UTF-8 text in strings', () => {
    expect(problem(utf8('{"a":"é ✓ 😀"}'))).toBe('ok');
  });

  it.each([
    ['nothing', ''],
    ['whitespace alone', ' '],
    ['two values', '1 2'],
    ['a trailing comma in an object', '{"a":1,}'],
    ['a trailing comma in an array', '[1,]'],
    ['a missing colon', '{"a" 1}'],
    ['a name that is no string', '{a:1}'],
    ['a single-quoted string', "'a'"],
    ['an unterminated string', '"a'],
    ['an unterminated object', '{"a":1'],
    ['an unterminated array', '[1'],
    ['a control character in a string', '"a\nb"'],
    ['an unknown escape', '"\\x"'],
    ['a short unicode escape', '"\\u00e"'],
    ['a non-hex unicode escape', '"\\u00eg"'],
    ['a high surrogate alone', '"\\uD83D"'],
    ['a high surrogate before another escape', '"\\uD83D\\n"'],
    ['a high surrogate before a high surrogate', '"\\uD83D\\uD83D"'],
    ['a low surrogate alone', '"\\uDE00"'],
    ['a leading zero', '01'],
    ['a minus alone', '-'],
    ['a plus sign', '+1'],
    ['a fraction without digits', '1.'],
    ['an exponent without digits', '1e'],
    ['a bare word', 'nul'],
    ['a capitalized literal', 'True'],
    ['NaN', 'NaN'],
  ])('refuses %s as malformed', (_, text) => {
    expect(problem(raw(text))).toBe('malformed');
  });

  it.each([
    ['a byte-order mark', [0xef, 0xbb, 0xbf, 0x31]],
    ['a byte outside ASCII outside a string', [0x31, 0xa0]],
    ['a lone continuation byte', [0x22, 0x80, 0x22]],
    ['an overlong form', [0x22, 0xc0, 0xaf, 0x22]],
    ['an encoded surrogate', [0x22, 0xed, 0xa0, 0x80, 0x22]],
    ['a scalar past U+10FFFF', [0x22, 0xf4, 0x90, 0x80, 0x80, 0x22]],
    ['a truncated sequence', [0x22, 0xe2, 0x9c, 0x22]],
  ])('refuses %s as malformed', (_, bytes) => {
    expect(problem(Uint8Array.from(bytes))).toBe('malformed');
  });

  it('refuses fractions and exponents, never magnitudes', () => {
    for (const text of ['1.5', '-0.0', '1e2', '1E+2', '1e-2', '[{"a":1.0}]']) {
      expect(problem(raw(text))).toBe('non_integer_number');
    }
    expect(problem(raw(`{"a":-${'9'.repeat(4000)}}`))).toBe('ok');
  });

  it(`takes nesting ${MAXIMUM_DEPTH} deep and refuses ${MAXIMUM_DEPTH + 1}`, () => {
    const nested = (depth: number, open: string, close: string) =>
      raw(open.repeat(depth) + close.repeat(depth));
    expect(problem(nested(MAXIMUM_DEPTH, '[', ']'))).toBe('ok');
    expect(problem(nested(MAXIMUM_DEPTH + 1, '[', ']'))).toBe('malformed');
    const objects = (depth: number) =>
      raw('{"a":'.repeat(depth - 1) + '{}' + '}'.repeat(depth - 1));
    expect(problem(objects(MAXIMUM_DEPTH))).toBe('ok');
    expect(problem(objects(MAXIMUM_DEPTH + 1))).toBe('malformed');
    expect(problem(raw('[{"a":['.repeat(21) + '[]' + ']}]'.repeat(21)))).toBe('ok');
    expect(problem(raw('[{"a":['.repeat(22) + ']}]'.repeat(22)))).toBe('malformed');
  });

  it('refuses a name given twice, its escapes resolved, at any depth', () => {
    expect(problem(raw('{"a":1,"a":2}'))).toBe('duplicate_member_name');
    expect(problem(raw('{"a":1,"\\u0061":2}'))).toBe('duplicate_member_name');
    expect(problem(raw('{"x":{"\\/":1,"/":2}}'))).toBe('duplicate_member_name');
    expect(problem(raw('[{"a":1},{"a":1}]'))).toBe('ok');
    expect(problem(raw('{"a":{"a":1}}'))).toBe('ok');
  });

  it('refuses a name outside ASCII, escaped or not, at any depth', () => {
    expect(problem(utf8('{"é":1}'))).toBe('non_ascii_member_name');
    expect(problem(raw('{"advic\\u00e9":1}'))).toBe('non_ascii_member_name');
    expect(problem(raw('{"a":[{"\\uD83D\\uDE00":1}]}'))).toBe('non_ascii_member_name');
    expect(problem(utf8('{"a":"é"}'))).toBe('ok');
  });

  it('answers the first problem in document order', () => {
    expect(problem(raw('{"a":1.5,"a":2}'))).toBe('non_integer_number');
    expect(problem(raw('{"a":1,"a":2.5}'))).toBe('duplicate_member_name');
    expect(problem(raw('{"\\u00e9":1,"a":1.5}'))).toBe('non_ascii_member_name');
    expect(problem(raw('{"a":1e2,"b":01}'))).toBe('non_integer_number');
    expect(problem(raw('{"a":01,"b":1e2}'))).toBe('malformed');
    expect(problem(raw('{"a":1,"a":2'))).toBe('duplicate_member_name');
    // As the engine: a string's encoding is judged once it closes, an escape as it is read.
    expect(problem(Uint8Array.from([...raw('{"a":"'), 0xff, ...raw('\\x"}')]))).toBe('malformed');
  });

  it('answers the top-level members with their spans, and null for any other value', () => {
    const text = raw('{ "a" : 1 , "\\u0062":{"c":[2]}}');
    const members = scanStrictJson(text);
    expect(members?.map(({ name }) => name)).toEqual(['a', 'b']);
    expect(
      members?.map(({ start, end }) => String.fromCharCode(...text.subarray(start, end))),
    ).toEqual(['"a" : 1', '"\\u0062":{"c":[2]}']);
    expect(scanStrictJson(raw('[{"a":1}]'))).toBeNull();
    expect(scanStrictJson(raw('"a"'))).toBeNull();
    expect(scanStrictJson(raw('{}'))).toEqual([]);
  });
});

const KEY = Uint8Array.from({ length: 33 }, (_, index) => index);
const SCHEMA = { required: { name: 'string', key: 'bytes' } } as const;

function reason(text: Uint8Array | string, unknown: 'refused' | 'ignored' = 'refused'): string {
  try {
    decodeBody(typeof text === 'string' ? raw(text) : text, { ...SCHEMA, unknown });
    return 'ok';
  } catch (error) {
    if (error instanceof StrictJsonBodyRejection) return error.reason;
    throw error;
  }
}

describe('decodeBody', () => {
  const key = toBase64(KEY);

  it('decodes its members, strings and canonical base64', () => {
    const body = raw(`{"key":"${key}","name":"mac-2"}`);
    for (const unknown of ['refused', 'ignored'] as const) {
      expect(decodeBody(body, { ...SCHEMA, unknown })).toEqual({ name: 'mac-2', key: KEY });
    }
  });

  it('matches a known name with its escapes resolved', () => {
    const body = raw(`{"n\\u0061me":"mac-2","\\u006bey":"${key}"}`);
    expect(decodeBody(body, { ...SCHEMA, unknown: 'refused' })).toEqual({
      name: 'mac-2',
      key: KEY,
    });
    expect(decodeBody(body, { ...SCHEMA, unknown: 'ignored' })).toEqual({
      name: 'mac-2',
      key: KEY,
    });
  });

  it('maps the scan to the body reasons', () => {
    for (const unknown of ['refused', 'ignored'] as const) {
      expect(reason('{"name":"a",', unknown)).toBe('malformed_body');
      expect(reason(`{"name":"a","key":"${key}","name":"b"}`, unknown)).toBe(
        'duplicate_member_name',
      );
      expect(reason(`{"name":"a","key":"${key}","x\\u00e9":1}`, unknown)).toBe(
        'non_ascii_member_name',
      );
      expect(reason(`{"name":"a","key":"${key}","x":1.5}`, unknown)).toBe('non_integer_number');
      expect(reason(`{"name":"a","key":"${key}","x":{"y":[1e2]}}`, unknown)).toBe(
        'non_integer_number',
      );
    }
  });

  it('refuses a known member that is missing, null or of the wrong kind as malformed_body', () => {
    for (const unknown of ['refused', 'ignored'] as const) {
      for (const body of [
        `{"name":"a"}`,
        `{"name":null,"key":"${key}"}`,
        `{"name":"a","key":null}`,
        `{"name":1,"key":"${key}"}`,
        `{"name":["a"],"key":"${key}"}`,
        `{"name":"a","key":7}`,
        '[]',
        '"a"',
        'null',
      ]) {
        expect(reason(body, unknown)).toBe('malformed_body');
      }
    }
  });

  it('refuses bytes in any but the canonical base64 spelling as malformed_body', () => {
    // KEY is 33 bytes, so its canonical form has no padding; the others are 1 and 2 bytes.
    for (const spelling of [
      key.slice(0, -1),
      `${key}=`,
      ` ${key}`,
      'AA_-',
      'AB==',
      'AAB=',
      'AA',
      'A===',
      '====',
    ]) {
      expect(reason(`{"name":"a","key":"${spelling}"}`)).toBe('malformed_body');
    }
    expect(reason('{"name":"a","key":"AA=="}')).toBe('ok');
    expect(reason('{"name":"a","key":""}')).toBe('ok');
  });

  it('refuses any other member as unknown_field, after the known members are checked', () => {
    expect(reason(`{"name":"a","key":"${key}","extra":true}`)).toBe('unknown_field');
    expect(reason(`{"name":"a","key":"${key}","extra":null}`)).toBe('unknown_field');
    expect(reason(`{"name":"a","extra":true}`)).toBe('malformed_body');
  });

  it('ignores any other member when asked, never parsing it', () => {
    const big = '9'.repeat(4000);
    expect(reason(`{"name":"a","key":"${key}","extra":true}`, 'ignored')).toBe('ok');
    expect(reason(`{"extra":{"deep":[-${big}]},"name":"a","key":"${key}"}`, 'ignored')).toBe('ok');
    expect(reason(`{"name":"a","key":"${key}","__proto__":{"name":1}}`, 'ignored')).toBe('ok');
    // Still scanned, so its fraction is refused.
    expect(reason(`{"name":"a","key":"${key}","extra":[0.5]}`, 'ignored')).toBe(
      'non_integer_number',
    );
  });

  it('copies nothing from a member it ignores into what it answers', () => {
    const body = raw(`{"extra":"x","name":"a","key":"${key}"}`);
    expect(Object.keys(decodeBody(body, { ...SCHEMA, unknown: 'ignored' })).sort()).toEqual([
      'key',
      'name',
    ]);
  });
});

describe('decodeBody, integer members', () => {
  const INTEGER = { required: { count: 'integer' }, unknown: 'refused' } as const;
  const decode = (text: string) => {
    try {
      return decodeBody(raw(text), INTEGER).count;
    } catch (error) {
      if (error instanceof StrictJsonBodyRejection) return error.reason;
      throw error;
    }
  };

  it('takes an integer JavaScript holds exactly, -0 as 0', () => {
    expect(decode('{"count":0}')).toBe(0);
    expect(decode('{"count":-7}')).toBe(-7);
    expect(Object.is(decode('{"count":-0}'), 0)).toBe(true);
    expect(decode(`{"count":${Number.MAX_SAFE_INTEGER}}`)).toBe(Number.MAX_SAFE_INTEGER);
    expect(decode(`{"count":${Number.MIN_SAFE_INTEGER}}`)).toBe(Number.MIN_SAFE_INTEGER);
  });

  it('refuses one beyond 2^53 - 1, or of another kind, as malformed_body', () => {
    for (const value of ['9007199254740992', '-9007199254740992', '1'.repeat(30), '"1"', 'null']) {
      expect(decode(`{"count":${value}}`)).toBe('malformed_body');
    }
    expect(decode('{}')).toBe('malformed_body');
    expect(decode('{"count":true}')).toBe('malformed_body');
  });

  it('refuses a fraction or an exponent in the scan', () => {
    expect(decode('{"count":1.0}')).toBe('non_integer_number');
    expect(decode('{"count":1e2}')).toBe('non_integer_number');
  });
});

describe('decodeBody, optional members', () => {
  const OPTIONAL = {
    required: { name: 'string' },
    optional: { age: 'integer' },
    unknown: 'ignored',
  } as const;
  const decode = (text: string, unknown: 'refused' | 'ignored' = 'ignored') => {
    try {
      return decodeBody(raw(text), { ...OPTIONAL, unknown });
    } catch (error) {
      if (error instanceof StrictJsonBodyRejection) return error.reason;
      throw error;
    }
  };

  it('answers one when present and leaves it out when omitted', () => {
    expect(decode('{"name":"a","age":7}')).toEqual({ name: 'a', age: 7 });
    expect(decode('{"name":"a"}')).toEqual({ name: 'a' });
    expect(Object.hasOwn(decode('{"name":"a"}') as object, 'age')).toBe(false);
    expect(decode('{"name":"a","\\u0061ge":7}')).toEqual({ name: 'a', age: 7 });
  });

  it('refuses one of the wrong kind as malformed_body, and a null one as unknown_field', () => {
    expect(decode('{"name":"a","age":"7"}')).toBe('malformed_body');
    expect(decode('{"name":"a","age":{}}')).toBe('malformed_body');
    expect(decode('{"name":"a","age":null}')).toBe('unknown_field');
    expect(decode('{"name":"a","age":null}', 'refused')).toBe('unknown_field');
    expect(decode('{"name":"a","age":1.5}')).toBe('non_integer_number');
  });

  it('checks every member for its kind before a null optional one', () => {
    expect(decode('{"age":null}')).toBe('malformed_body');
    expect(decode('{"name":1,"age":null}')).toBe('malformed_body');
  });

  it('counts an optional member as known when unknown members are refused', () => {
    expect(decode('{"name":"a","age":7}', 'refused')).toEqual({ name: 'a', age: 7 });
    expect(decode('{"name":"a","other":7}', 'refused')).toBe('unknown_field');
  });
});
