const { save, find, updateExpiryDate, updateKey } = require("./dynamodb.js")
const crypto = require("crypto")

const ADMIN_API_KEY = process.env.ADMIN_API_KEY

const lambda_handler = async (event) => {
  console.info(JSON.stringify(event))

  try {
    if (event && (event.url || event.nonce)) {
      return await invokeLambdaHandler(event)
    }
    const { requestContext, headers, queryStringParameters, body } = event
    const { path, method } = requestContext.http

    if (!requireAdmin(headers)) {
      return jsonResponse(403, { error: "Forbidden" })
    }

    if (method === "POST" && path.endsWith("/generateKey")) {
      const domainDto = parseCreateReqBodyToDomainDto(body)
      return await createKey(domainDto)
    }
    if (method === "PUT" && path.endsWith("/refreshKey")) {
      const paramsDto = parseQueryToDomainDto(queryStringParameters)
      return await refreshKey(paramsDto)
    }
    if (method === "PUT" && path.endsWith("/updateExpiryDate")) {
      const paramsDto = parseQueryToDomainDto(queryStringParameters)
      const expiryDate = parseUpdateReqBodyExpiryDate(body)
      return await setExpiryDate(paramsDto, expiryDate)
    }
    if (method === "GET" && path.endsWith("/getKey")) {
      const domainDto = parseQueryToDomainDto(queryStringParameters)
      return await getKey(domainDto)
    }

    return jsonResponse(404, { error: "Unknown endpoint" })
  } catch (err) {
    console.error(err)
    const status = err.statusCode || 500
    const message = err.message || "Internal Server Error"
    return jsonResponse(status, { error: message })
  }
}

async function invokeLambdaHandler(event) {
  const { url, nonce } = event
  const domainDto = parseQueryToDomainDto({ url, nonce })
  return getKey(domainDto)
}

function requireAdmin(headers) {
  const provided = headers["x-api-key"] || headers["X-Api-Key"]
  return provided && provided === ADMIN_API_KEY
}

function parseCreateReqBodyToDomainDto(body) {
  let data
  try {
    data = JSON.parse(body || "{}")
  } catch (err) {
    throw { message: "Invalid JSON body", statusCode: 400 }
  }

  const { url, nonce, expiryAt } = data

  if (!url || typeof url !== "string") {
    throw { message: "Invalid url", statusCode: 400 }
  }
  if (!nonce || typeof nonce !== "string") {
    throw { message: "Invalid nonce", statusCode: 400 }
  }
  if (expiryAt && typeof expiryAt !== "number") {
    throw { message: "Invalid expiryAt", statusCode: 400 }
  }

  return { url, nonce, expiryAt: expiryAt || null }
}

function parseUpdateReqBodyExpiryDate(body) {
  let data
  try {
    data = JSON.parse(body || "{}")
  } catch (err) {
    throw { message: "Invalid JSON body", statusCode: 400 }
  }

  const { expiryAt } = data
  if (typeof expiryAt !== "number") {
    throw { message: "Invalid expiryAt", statusCode: 400 }
  }

  return expiryAt ?? null
}

function parseQueryToDomainDto(query) {
  if (!query) {
    throw { message: "Missing query parameters", statusCode: 400 }
  }
  const { url, nonce } = query
  if (!url || typeof url !== "string") {
    throw { message: "Invalid url", statusCode: 400 }
  }
  if (!nonce || typeof nonce !== "string") {
    throw { message: "Invalid nonce", statusCode: 400 }
  }
  return { url, nonce }
}

async function createKey(dto) {
  const keyValue = crypto.randomBytes(32).toString("base64url")

  try {
    const record = await save(dto, keyValue)
    return jsonResponse(200, record)
  } catch (error) {
    if (error.name === "ConditionalCheckFailedException") {
      return jsonResponse(422, {
        error: "Key already exists for this domain and nonce",
      })
    }
    console.error("DynamoDB PutItem error:", error)
    throw { message: "Failed to generate key", statusCode: 500 }
  }
}

async function refreshKey(paramsDto) {
  const keyValue = crypto.randomBytes(32).toString("base64url")

  try {
    const result = await updateKey(paramsDto, keyValue)
    return jsonResponse(200, result)
  } catch (error) {
    if (error.name === "ConditionalCheckFailedException") {
      return jsonResponse(404, { error: "Record not found" })
    }
    console.error("DynamoDB PutItem error:", error)
    throw { message: "Failed to refresh key", statusCode: 500 }
  }
}

async function setExpiryDate(paramsDto, expiryAt) {
  try {
    const result = await updateExpiryDate(paramsDto, expiryAt)
    return jsonResponse(200, result)
  } catch (error) {
    if (error.name === "ConditionalCheckFailedException") {
      return jsonResponse(404, { error: "Record not found" })
    }
    console.error("DynamoDB PutItem error:", error)
    throw { message: "Failed to update expiryAt", statusCode: 500 }
  }
}

async function getKey(dto) {
  const record = await find(dto)
  if (!record) {
    return jsonResponse(404, { error: "Not found" })
  }
  return jsonResponse(200, record)
}

function jsonResponse(statusCode, body) {
  return {
    statusCode,
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  }
}

module.exports = { lambda_handler }
