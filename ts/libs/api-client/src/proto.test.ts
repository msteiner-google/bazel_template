import assert from 'node:assert/strict';
import test from 'node:test';
import { create, fromBinary, toBinary, toJson } from '@bufbuild/protobuf';

import { GreetingSchema } from './proto/greeter_pb.js';

test('generated TypeScript protobuf round-trips binary and JSON', () => {
  const msg = create(GreetingSchema, {
    message: 'Hello, Protobuf!',
    backend: 'angular',
    source: 'proto/greeter/v1',
    nameLength: 8n,
  });

  const bytes = toBinary(GreetingSchema, msg);
  const decoded = fromBinary(GreetingSchema, bytes);
  assert.equal(decoded.message, 'Hello, Protobuf!');
  assert.equal(decoded.nameLength, 8n);

  const json = toJson(GreetingSchema, decoded);
  assert.deepEqual(json, {
    message: 'Hello, Protobuf!',
    backend: 'angular',
    source: 'proto/greeter/v1',
    nameLength: '8',
  });
});
