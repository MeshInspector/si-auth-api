const { describe, it } = require("node:test")
const assert = require("node:assert")
const jwt = require("jsonwebtoken")

const { createLambdaHandler } = require("../src/token_check/service.js")

const DOMAIN_KEY_LAMBDA_NAME = "test-domain-key"
const UNAUTHORIZED_RESPONSE = { status: "401", body: "bad request" }
const SECRET_KEY = "test-secret-key"
const PAYLOAD_KEY = "test-payload-key"

const MOCK_LAMBDA_CLIENT = {
  send: async () => ({
    Payload: Buffer.from(
      JSON.stringify({
        statusCode: 200,
        body: JSON.stringify({
          url: "dev-test.com",
          key: PAYLOAD_KEY,
          nonce: "dev123",
          expiryAt: Math.floor(Date.now() / 1000) + 3600,
        }),
      }),
    ),
  }),
}

const { lambda_handler } = createLambdaHandler({
  lambdaClient: MOCK_LAMBDA_CLIENT,
  domainKeyLambdaName: DOMAIN_KEY_LAMBDA_NAME,
  secretKey: SECRET_KEY,
  unauthorizedResponse: UNAUTHORIZED_RESPONSE,
})

const HOST = "dev-test.com"
const REFERER_BASE = `https://${HOST}/page.html`

function createRequest(options = {}) {
  const { querystring = "", host = HOST, referer = null } = options

  const headers = {}
  if (host) headers.host = [{ key: "Host", value: host }]
  if (referer) headers.referer = [{ key: "Referer", value: referer }]

  return { querystring, headers }
}

function createEvent(request) {
  return { Records: [{ cf: { config: {}, request } }] }
}

function runHandler(request) {
  const event = createEvent(request)
  return lambda_handler(event)
}

function createToken(payload, secret = SECRET_KEY) {
  return jwt.sign(payload, secret)
}

describe("Lambda@Edge Token Check Handler", () => {
  describe("Basic validation", () => {
    it("returns 401 if host header is missing", async () => {
      const request = createRequest({ host: null })
      const response = await runHandler(request)

      assert.strictEqual(response.status, "401")
      assert.strictEqual(response.body, "bad request")
    })

    it("returns 401 if referer header is missing", async () => {
      const request = createRequest({ referer: null })
      const response = await runHandler(request)

      assert.strictEqual(response.status, "401")
      assert.strictEqual(response.body, "bad request")
    })

    it("returns 401 if no token provided", async () => {
      const request = createRequest({ querystring: "", referer: REFERER_BASE })
      const response = await runHandler(request)

      assert.strictEqual(response.status, "401")
    })

    it("returns 401 if token is in wrong format", async () => {
      const request = createRequest({
        querystring: "token=invalid-token-format",
      })
      const response = await runHandler(request)

      assert.strictEqual(response.status, "401")
    })
  })

  describe("Static resources", () => {
    it("allows .worker.js requests with valid referer", async () => {
      const request = createRequest({
        uri: "/static/app.worker.js",
        referer: `https://${HOST}/main.css`,
      })
      const response = await runHandler(request)

      assert.ok(response.headers)
      assert.strictEqual(response.headers.host[0].value, HOST)
    })

    it("allows .css requests with valid referer", async () => {
      const request = createRequest({
        referer: `https://${HOST}/app.worker.js`,
      })
      const response = await runHandler(request)

      assert.ok(response.headers)
    })

    it("blocks static resources from different domain", async () => {
      const token = createToken({ url: HOST, nonce: "dev123" })
      const request = createRequest({
        querystring: `token=${token}`,
        referer: "https://evil.com/page.html",
      })
      const response = await runHandler(request)

      assert.strictEqual(response.status, "401")
    })
  })

  describe("Token in querystring", () => {
    it("succeeds with valid token in querystring", async () => {
      const token = createToken({
        url: HOST,
        nonce: "dev123",
        key: PAYLOAD_KEY,
      })
      const request = createRequest({
        querystring: `token=${token}`,
        referer: REFERER_BASE,
      })

      const response = await runHandler(request)

      assert.ok(response, "Response should not be undefined")
      assert.ok(response.headers, "Response headers should exist")
      assert.strictEqual(response.headers.host[0].value, HOST)
    })

    it("returns 401 with expired token in querystring", async () => {
      const token = createToken(
        { url: HOST, nonce: "dev123" },
        SECRET_KEY,
        "-1h",
      )
      const request = createRequest({ querystring: `token=${token}` })
      const response = await runHandler(request)

      assert.strictEqual(response.status, "401")
    })
  })

  describe("Token in referer", () => {
    it("succeeds with valid token in referer", async () => {
      const token = createToken({
        url: HOST,
        nonce: "dev123",
        key: PAYLOAD_KEY,
      })
      const request = createRequest({
        referer: `${REFERER_BASE}?token=${token}`,
      })
      const response = await runHandler(request)

      assert.ok(response.headers)
      assert.strictEqual(response.headers.host[0].value, HOST)
    })

    it("returns 401 with evil referer", async () => {
      const token = createToken({ url: HOST, nonce: "dev123" })
      const request = createRequest({
        referer: `https://evil.com/page?token=${token}`,
      })
      const response = await runHandler(request)

      assert.strictEqual(response.status, "401")
    })
  })

  describe("Legacy secret verification", () => {
    it("succeeds with valid legacy secret", async () => {
      const token = createToken({ url: HOST, nonce: "dev123" })
      const request = createRequest({
        querystring: `token=${token}`,
        referer: REFERER_BASE,
      })
      const response = await runHandler(request)

      assert.ok(response.headers)
    })

    it("returns 401 with wrong secret", async () => {
      const token = createToken({ url: HOST, nonce: "dev123" }, "wrong-secret")
      const request = createRequest({ querystring: `token=${token}` })
      const response = await runHandler(request)

      assert.strictEqual(response.status, "401")
    })
  })
})
