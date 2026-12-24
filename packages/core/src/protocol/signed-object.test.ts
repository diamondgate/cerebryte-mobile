import { describe, expect, it } from 'vitest';
import vector from '../../../../spec/engine/signed-object.json' with { type: 'json' };
import { nodeProvider } from '../../test/node-provider';
import {
  type HeaderFields,
  type Label,
  alice,
  bytes,
  concat,
  encodeHeader as fixtureHeader,
  FLEET,
  frame,
  headerFields,
  hex,
  IDENTITY,
  INT64_MAX,
  INT64_MIN,
  long,
  PRESENCE,
  UINT64_MAX,
  unsignedObject,
} from '../../test/signed-object.fixtures';
import {
  type SignedObjectHeader,
  contentHash,
  encodeHeader,
  encodeSignedObject,
  encodeSignerReference,
  parseSignedObject,
  signatureContext,
  SignedObjectRejection,
} from './signed-object';

const valid = bytes(vector.objects.valid);
const validHash = vector.cases[0]?.steps[0]?.content_hash;

function reason(data: Uint8Array): string {
  try {
    parseSignedObject(data);
  } catch (error) {
    if (error instanceof SignedObjectRejection) return error.reason;
    throw error;
  }
  return 'parsed';
}

const parse = async (overrides: Partial<HeaderFields>) =>
  reason(await unsignedObject(headerFields(overrides)));

describe('parseSignedObject with the vector object "valid"', () => {
  it('reads every header field', async () => {
    const object = parseSignedObject(valid);
    const { header } = object;
    expect(header.protocolVersion).toStrictEqual({ major: 1, minor: 0 });
    expect(header.suite).toBe(1);
    expect(header.objectType).toBe('job-spec');
    expect(header.fleetId).toStrictEqual(FLEET);
    expect(header.expiresAt - header.issuedAt).toBe(3600n);
    expect([header.epoch, header.rosterVersion]).toStrictEqual([1n, 1n]);
    expect(header.signer).toStrictEqual(alice);
    expect(header.presenceSigner).toBeNull();
    expect(header.audience).toBe('worker-1');
    expect(object.salt.length).toBe(32);
    expect(object.signatures.map(({ signer, role }) => ({ signer, role }))).toStrictEqual([
      { signer: alice, role: 'identity' },
    ]);
    expect(signatureContext(header)).toBe('cerebryte/v1/object/job-spec');
    expect(hex(await contentHash(nodeProvider, object))).toBe(validHash);
  });

  it('refuses every proper prefix, and any trailing bytes', () => {
    for (let length = 0; length < valid.length; length++) {
      if (reason(valid.subarray(0, length)) !== 'malformed') throw new Error(`prefix ${length}`);
    }
    expect(reason(concat(valid, [0]))).toBe('malformed');
    expect(reason(concat(valid, new Uint8Array(4096)))).toBe('malformed');
  });

  it('refuses anything but a Uint8Array', () => {
    for (const other of [new Uint8Array(valid).buffer, new Uint16Array(valid), Array.from(valid)]) {
      expect(() => parseSignedObject(other as unknown as Uint8Array)).toThrow(TypeError);
    }
  });

  it('copies its input, and returns fields that share no bytes', () => {
    const input = new Uint8Array(valid);
    const object = parseSignedObject(input);
    input.fill(0);
    object.header.fleetId.fill(0);
    object.salt.fill(0);
    const fresh = parseSignedObject(valid);
    expect(object.encodedHeader).toStrictEqual(fresh.encodedHeader);
    expect(object.body).toStrictEqual(fresh.body);
    expect(object.signatures).toStrictEqual(fresh.signatures);
  });
});

describe('parseSignedObject framing', () => {
  const header = fixtureHeader(headerFields());
  const section = new Uint8Array(32);
  const slot = { label: { signer: alice, role: IDENTITY }, signature: [1, 2, 3] };
  const u32Max = [0xff, 0xff, 0xff, 0xff];

  it.each([
    ['header', concat(u32Max, header)],
    ['body section', concat(long(header), new Uint8Array(32), u32Max, section)],
    [
      'signature',
      concat(
        long(header),
        new Uint8Array(32),
        long(section),
        [1, 1, 5, ...'alice'.split('').map((c) => c.charCodeAt(0)), 1],
        u32Max,
        [0],
      ),
    ],
  ])('refuses a %s length of 2^32 - 1 without reading past the input', (_, data) => {
    expect(reason(data)).toBe('malformed');
  });

  it('accepts a body section of exactly the salt, and refuses 31 bytes', () => {
    expect(
      parseSignedObject(frame(header, new Uint8Array(32), section, [slot])).body,
    ).toStrictEqual(new Uint8Array(0));
    expect(reason(frame(header, new Uint8Array(32), section.subarray(1), [slot]))).toBe(
      'malformed',
    );
  });

  it.each([0, 3, 255])('refuses a signature count of %i', (count) => {
    const slots = Array.from({ length: count }, () => slot);
    expect(reason(frame(header, new Uint8Array(32), section, slots))).toBe('malformed');
  });

  it.each([0, 4, 255])('refuses signer kind %i in a slot', (byte) => {
    const slots = [
      { label: { signer: { kind: 'raw' as const, byte }, role: IDENTITY }, signature: [1] },
    ];
    expect(reason(frame(header, new Uint8Array(32), section, slots))).toBe('malformed');
  });

  it.each([0, 3, 255])('refuses role %i in a slot', (role) => {
    expect(
      reason(
        frame(header, new Uint8Array(32), section, [{ ...slot, label: { signer: alice, role } }]),
      ),
    ).toBe('malformed');
  });

  it('reports a framing fault before the protocol version', async () => {
    const object = await unsignedObject(headerFields({ major: 2 }));
    expect(reason(object)).toBe('unsupported_protocol_version');
    expect(reason(concat(object, [0]))).toBe('malformed');
  });
});

describe('parseSignedObject protocol version', () => {
  it.each([
    [0, 65535, 'protocol_version_below_floor'],
    [1, 1, 'unsupported_protocol_version'],
    [2, 0, 'unsupported_protocol_version'],
    [65535, 65535, 'unsupported_protocol_version'],
  ])('refuses %i.%i as %s, before the rest of the header', async (major, minor, expected) => {
    expect(await parse({ major, minor })).toBe(expected);
    const short = concat([major >> 8, major & 0xff, minor >> 8, minor & 0xff], [0xff]);
    const object = frame(short, new Uint8Array(32), new Uint8Array(32), [
      { label: { signer: alice, role: IDENTITY }, signature: [1] },
    ]);
    expect(reason(object)).toBe(expected);
  });

  it('refuses a header too short to hold the version', () => {
    const object = frame(Uint8Array.of(0, 1, 0), new Uint8Array(32), new Uint8Array(32), [
      { label: { signer: alice, role: IDENTITY }, signature: [1] },
    ]);
    expect(reason(object)).toBe('malformed');
  });
});

describe('parseSignedObject tokens, checked on raw bytes', () => {
  it.each([
    ['empty', []],
    ['a space (0x20)', [0x77, 0x20, 0x31]],
    ['DEL (0x7F)', [0x77, 0x7f]],
    ['a non-ASCII byte (0x80)', [0x77, 0x80]],
    ['0xFF', [0xff]],
    ['a UTF-8 byte-order mark', [0xef, 0xbb, 0xbf, 0x77]],
    ['a NUL', [0x77, 0x00]],
  ])('refuses an audience, object type or signer id that is %s', async (_, token) => {
    expect(await parse({ audience: token })).toBe('malformed');
    expect(await parse({ objectType: token })).toBe('malformed');
    const signer = { kind: 'roster-key' as const, id: token };
    expect(await parse({ signerList: [{ signer, role: IDENTITY }] })).toBe('malformed');
  });

  it('accepts the edges of the range, 0x21 and 0x7E, and a 255-byte token', async () => {
    expect(await parse({ audience: [0x21, 0x7e] })).toBe('parsed');
    const object = parseSignedObject(
      await unsignedObject(headerFields({ audience: 'a'.repeat(255) })),
    );
    expect(object.header.audience).toBe('a'.repeat(255));
  });

  it('bounds the object type at 235 bytes, so the context fits in 255', async () => {
    const object = parseSignedObject(
      await unsignedObject(headerFields({ objectType: 't'.repeat(235) })),
    );
    expect(signatureContext(object.header).length).toBe(255);
    expect(await parse({ objectType: 't'.repeat(236) })).toBe('malformed');
  });
});

describe('parseSignedObject integers', () => {
  it('reads issued-at and expiry as signed i64, and epoch and roster version as u64', async () => {
    const fields = headerFields({
      issuedAt: INT64_MIN,
      expiresAt: INT64_MAX,
      epoch: UINT64_MAX,
      rosterVersion: UINT64_MAX,
    });
    const { header } = parseSignedObject(await unsignedObject(fields));
    expect([header.issuedAt, header.expiresAt]).toStrictEqual([INT64_MIN, INT64_MAX]);
    expect([header.epoch, header.rosterVersion]).toStrictEqual([UINT64_MAX, UINT64_MAX]);
  });

  it.each([
    ['equal to issued-at', 100n, 100n],
    ['before issued-at', 100n, 99n],
    ['negative after a positive issued-at, as a signed read sees it', INT64_MAX, INT64_MIN],
  ])('refuses an expiry %s', async (_, issuedAt, expiresAt) => {
    expect(await parse({ issuedAt, expiresAt })).toBe('malformed');
  });
});

describe('parseSignedObject signer list', () => {
  const certificate = {
    kind: 'session-certificate' as const,
    certificateHash: new Uint8Array(32).fill(7),
  };
  const development = { kind: 'development-key' as const };

  it('reads session-certificate and development references', async () => {
    const signerList: Label[] = [
      { signer: certificate, role: IDENTITY },
      { signer: development, role: PRESENCE },
    ];
    const { header } = parseSignedObject(await unsignedObject(headerFields({ signerList })));
    expect(header.signer).toStrictEqual(certificate);
    expect(header.presenceSigner).toStrictEqual(development);
  });

  it('refuses a truncated session-certificate hash', async () => {
    const signer = { kind: 'session-certificate' as const, certificateHash: new Uint8Array(31) };
    expect(await parse({ signerList: [{ signer, role: IDENTITY }] })).toBe('malformed');
  });

  it.each<[string, Label[]]>([
    ['empty', []],
    ['presence only', [{ signer: alice, role: PRESENCE }]],
    [
      'presence first',
      [
        { signer: alice, role: PRESENCE },
        { signer: alice, role: IDENTITY },
      ],
    ],
    [
      'two identities',
      [
        { signer: alice, role: IDENTITY },
        { signer: alice, role: IDENTITY },
      ],
    ],
    [
      'three labels',
      [
        { signer: alice, role: IDENTITY },
        { signer: alice, role: PRESENCE },
        { signer: alice, role: PRESENCE },
      ],
    ],
    ['an unknown kind', [{ signer: { kind: 'raw', byte: 4 }, role: IDENTITY }]],
    ['an unknown role', [{ signer: alice, role: 3 }]],
  ])('refuses a header signer list that is %s', async (_, signerList) => {
    expect(await parse({ signerList })).toBe('malformed');
  });

  it('refuses slots that differ from the header list in kind, id or role', async () => {
    const header = fixtureHeader(headerFields());
    const withSlot = (label: Label) =>
      reason(frame(header, new Uint8Array(32), new Uint8Array(32), [{ label, signature: [1] }]));
    expect(withSlot({ signer: alice, role: IDENTITY })).toBe('parsed');
    expect(withSlot({ signer: development, role: IDENTITY })).toBe('signer_list_mismatch');
    expect(withSlot({ signer: { kind: 'roster-key', id: 'alicf' }, role: IDENTITY })).toBe(
      'signer_list_mismatch',
    );
    expect(withSlot({ signer: alice, role: PRESENCE })).toBe('signer_list_mismatch');
  });

  it('refuses a header listing three labels even when two slots match its first two', () => {
    const identity = { signer: alice, role: IDENTITY };
    const presence = { signer: alice, role: PRESENCE };
    const header = fixtureHeader(headerFields({ signerList: [identity, presence, presence] }));
    const slots = [identity, presence].map((label) => ({ label, signature: [1] }));
    expect(reason(frame(header, new Uint8Array(32), new Uint8Array(32), slots))).toBe('malformed');
  });

  it('reports a malformed header before a signer list mismatch', async () => {
    const header = fixtureHeader(headerFields({ audience: 'worker 1' }));
    const object = frame(header, new Uint8Array(32), new Uint8Array(32), [
      { label: { signer: development, role: IDENTITY }, signature: [1] },
    ]);
    expect(reason(object)).toBe('malformed');
  });
});

describe('encodeHeader and encodeSignedObject', () => {
  const parseable = Object.entries(vector.objects).filter(
    ([, encoded]) => reason(bytes(encoded)) === 'parsed',
  );

  it('re-encode every vector object but those the vectors refuse while parsing', () => {
    const parseReasons = [
      'malformed',
      'protocol_version_below_floor',
      'unsupported_protocol_version',
      'signer_list_mismatch',
    ];
    const refusedWhileParsing = new Set(
      vector.cases.flatMap((c) =>
        c.steps.filter((step) => parseReasons.includes(step.expect)).map((step) => step.object),
      ),
    );
    const expected = Object.keys(vector.objects).filter((name) => !refusedWhileParsing.has(name));
    expect(parseable.map(([name]) => name)).toStrictEqual(expected);
    expect(parseable.length).toBe(31);
  });

  it.each(parseable)('re-encode the vector object %s byte for byte', (_, encoded) => {
    const object = parseSignedObject(bytes(encoded));
    expect(encodeHeader(object.header)).toStrictEqual(object.encodedHeader);
    expect(encodeSignedObject(object)).toStrictEqual(bytes(encoded));
  });

  it('round-trip the edges of every field', async () => {
    const certificateHash = new Uint8Array(32).fill(0xa5);
    for (const fields of [
      headerFields({
        issuedAt: INT64_MIN,
        expiresAt: INT64_MAX,
        epoch: UINT64_MAX,
        rosterVersion: UINT64_MAX,
        suite: 0xffff,
        objectType: 't'.repeat(235),
        audience: '!'.repeat(255),
      }),
      headerFields({
        issuedAt: -1n,
        expiresAt: 0n,
        epoch: 0n,
        rosterVersion: 0n,
        suite: 0,
        objectType: '~',
        signerList: [
          { signer: { kind: 'session-certificate', certificateHash }, role: IDENTITY },
          { signer: { kind: 'development-key' }, role: PRESENCE },
        ],
      }),
    ]) {
      const object = parseSignedObject(await unsignedObject(fields));
      expect(encodeHeader(object.header)).toStrictEqual(fixtureHeader(fields));
    }
  });

  const header: SignedObjectHeader = parseSignedObject(valid).header;

  it.each<[string, Partial<SignedObjectHeader>, ErrorConstructor]>([
    ['a version below the floor', { protocolVersion: { major: 0, minor: 9 } }, RangeError],
    ['a newer minor version', { protocolVersion: { major: 1, minor: 1 } }, RangeError],
    ['a fractional version', { protocolVersion: { major: 1, minor: 0.5 } }, RangeError],
    ['a suite beyond u16', { suite: 0x10000 }, RangeError],
    ['a negative suite', { suite: -1 }, RangeError],
    ['a suite that is not a number', { suite: 1n as unknown as number }, TypeError],
    ['an object type with a space', { objectType: 'job spec' }, RangeError],
    ['an empty object type', { objectType: '' }, RangeError],
    ['a non-ASCII object type', { objectType: 'job-sp\u00e9c' }, RangeError],
    ['a character that truncates to a token byte', { objectType: '\u0161' }, RangeError],
    ['an object type of 236 bytes', { objectType: 't'.repeat(236) }, RangeError],
    ['an object type that is not a string', { objectType: 1 as unknown as string }, TypeError],
    ['a 15-byte fleet id', { fleetId: new Uint8Array(15) }, RangeError],
    ['a fleet id that is not a Uint8Array', { fleetId: Array.from(FLEET) as never }, TypeError],
    ['a 17-byte unique id', { uniqueId: new Uint8Array(17) }, RangeError],
    ['an expiry equal to issued-at', { expiresAt: header.issuedAt }, RangeError],
    ['an issued-at beyond i64', { issuedAt: INT64_MIN - 1n }, RangeError],
    ['an expiry beyond i64', { expiresAt: INT64_MAX + 1n }, RangeError],
    ['an expiry that is a number', { expiresAt: 1 as unknown as bigint }, TypeError],
    ['a negative epoch', { epoch: -1n }, RangeError],
    ['a roster version beyond u64', { rosterVersion: UINT64_MAX + 1n }, RangeError],
    [
      'a signer id that is not a token',
      { signer: { kind: 'roster-key', id: 'al ice' } },
      RangeError,
    ],
    [
      'a 31-byte certificate hash',
      { signer: { kind: 'session-certificate', certificateHash: new Uint8Array(31) } },
      RangeError,
    ],
    ['an unknown signer kind', { signer: { kind: 'other' } as never }, TypeError],
    ['an audience with a NUL', { audience: 'worker\u0000' }, RangeError],
    ['an audience of 256 bytes', { audience: 'a'.repeat(256) }, RangeError],
  ])('encodeHeader refuses %s', (_, overrides, error) => {
    expect(() => encodeHeader({ ...header, ...overrides })).toThrow(error);
  });

  it('encodeSignedObject refuses fields of the wrong length or count', () => {
    const object = parseSignedObject(valid);
    const [slot] = object.signatures;
    if (!slot) throw new Error('the vector object has a slot');
    for (const [overrides, error] of [
      [{ bodyDigest: new Uint8Array(31) }, RangeError],
      [{ salt: new Uint8Array(33) }, RangeError],
      [{ body: Array.from(object.body) }, TypeError],
      [{ signatures: [] }, RangeError],
      [{ signatures: [slot, slot, slot] }, RangeError],
      [{ signatures: [{ ...slot, role: 'other' }] }, TypeError],
    ] as const) {
      expect(() => encodeSignedObject({ ...object, ...(overrides as object) })).toThrow(error);
    }
  });

  it.each(['toString', 'constructor', '__proto__', 'hasOwnProperty', 'valueOf', ''])(
    'encodeSignedObject refuses the role name %j, which an object lookup would find',
    (role) => {
      const object = parseSignedObject(valid);
      const [slot] = object.signatures;
      if (!slot) throw new Error('the vector object has a slot');
      const signatures = [{ ...slot, role: role as 'identity' }];
      expect(() => encodeSignedObject({ ...object, signatures })).toThrow(
        new TypeError('signature label: unknown role'),
      );
    },
  );

  it('encodeSignerReference writes each kind as the parser reads it', () => {
    expect(encodeSignerReference(alice as never)).toStrictEqual(
      Uint8Array.of(1, 5, ...Array.from('alice', (c) => c.charCodeAt(0))),
    );
    expect(
      encodeSignerReference({
        kind: 'session-certificate',
        certificateHash: new Uint8Array(32).fill(1),
      }),
    ).toStrictEqual(Uint8Array.of(2, ...new Uint8Array(32).fill(1)));
    expect(encodeSignerReference({ kind: 'development-key' })).toStrictEqual(Uint8Array.of(3));
  });
});
