import { assert } from "chai"
import * as Formatter from "../src/formatter.js"
import * as Parser from "../src/parser.js"
import * as DID from "../src/did.js"

describe("formatter nbf=0", () => {
  it("preserves nbf when set to 0", () => {
    const payload = {
      iss: DID.parse("did:key:z6Mkk89bC3JrVqKie71YEcc5M1SMVxuCgNx6zLZ8SYJsxALi"),
      aud: DID.parse("did:key:z6MkffDZCkCTWreg8868fG1GFxbcJj5P5P2fG2hJ9hK8n3n1"),
      att: [{ with: "storage://example.com/1", can: "store/add" }],
      prf: [],
      fct: [],
      exp: 1700000000,
      nbf: 0,
    }
    const encoded = Formatter.formatPayload(payload)
    const decoded = Parser.parsePayload(encoded)
    assert.strictEqual(decoded.nbf, 0)
  })
})
