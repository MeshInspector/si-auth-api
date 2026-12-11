const JWT = require("jsonwebtoken")
const { InvokeCommand } = require("@aws-sdk/client-lambda")

function createLambdaHandler({
  lambdaClient,
  domainKeyLambdaName,
  secretKey,
  unauthorizedResponse = { status: "401", body: "bad request" },
}) {
  const lambda_handler = async (event) => {
    const request = event.Records[0].cf.request
    console.info(JSON.stringify(request))

    const host = request.headers.host?.[0]?.value
    const referer = request.headers.referer?.[0]?.value

    if (!host || !referer) {
      return unauthorizedResponse
    }

    if (
      referer.includes(host) &&
      (referer.endsWith(".worker.js") || referer.endsWith(".css"))
    ) {
      return request
    }

    const token = extractToken(request.querystring, referer)
    if (!token) {
      console.error("Token not found or invalid format")
      return unauthorizedResponse
    }

    const verifiedToken = await verifyToken(token)
    if (!verifiedToken || !verifiedToken.hasOwnProperty("url")) {
      console.error("Token verification failed")
      return unauthorizedResponse
    }

    if (!referer.includes(verifiedToken.url) && !referer.includes(host)) {
      console.error("Token verification failed or missing URL claim")
      return unauthorizedResponse
    }

    console.info("Authentication successful", { url: verifiedToken.url })
    return request
  }

  function extractToken(querystring, referer) {
    try {
      if (querystring) {
        const params = new URLSearchParams(querystring)
        const token = params.get("token")
        if (token) {
          return token
        }
      }
      if (referer) {
        const refererUrl = new URL(referer)
        const token = refererUrl.searchParams.get("token")
        if (token) {
          return token
        }
      }
    } catch (error) {
      console.error("Error extracting token:", error)
    }
    return null
  }

  async function verifyToken(token) {
    try {
      const verifiedToken = JWT.verify(token, secretKey)
      if (!verifiedToken?.url) {
        console.error("Verified JWT missing required claims")
        return null
      }

      isNewToken = verifiedToken.url && verifiedToken.nonce && verifiedToken.key
      if (isNewToken) {
        isValid = await isPayloadKeyValidatedByApi(verifiedToken)
        if (!isValid) {
          console.error("API token key validation failed")
          return null
        }
      } else {
      	console.info("Falling back to legacy token verification")
	  }

      return verifiedToken
    } catch (error) {
      if (error.name === "TokenExpiredError") {
        console.error("JWT token expired:", error.message)
      } else if (error.name === "JsonWebTokenError") {
        console.error("JWT verification error:", error.message)
      } else console.error("Token verification failed:", error)
      return null
    }
  }

  async function isPayloadKeyValidatedByApi(token) {
    const { url, nonce, key } = token

    const apiResp = await getKeyFromApi(url, nonce)
    if (!apiResp?.key || key !== apiResp.key) {
      console.error("API token key mismatch")
      return false
    }

    const now = Math.floor(Date.now() / 1000)
    if (apiResp.expiryAt && apiResp.expiryAt <= now) {
      console.error("API token key expired", {
        url,
        expiryAt: new Date(apiResp.expiryAt * 1000).toISOString(),
      })
      return false
    }
    return true
  }

  async function getKeyFromApi(url, nonce) {
    const command = new InvokeCommand({
      FunctionName: domainKeyLambdaName,
      InvocationType: "RequestResponse",
      Payload: JSON.stringify({ url, nonce }),
    })

    const result = await lambdaClient.send(command)

    if (!result.Payload) {
      console.error("Empty response from domain key Lambda")
      return null
    }

    const resultString = Buffer.from(result.Payload).toString("utf-8")
    const apiResponse = JSON.parse(resultString)

    if (apiResponse.statusCode !== 200) {
      console.error("Domain key Lambda returned error:", apiResponse.statusCode)
      return null
    }

    const payload = JSON.parse(apiResponse.body)
    if (!payload?.key || !payload?.nonce || payload.nonce !== nonce) {
      console.error("Invalid response structure from domain-key Lambda")
      return null
    }

    if (payload.expiryAt) {
      const expiryNum = Number(payload.expiryAt)
      if (isNaN(expiryNum)) {
        console.error("Invalid expiryAt format:", payload.expiryAt)
        return null
      }
      payload.expiryAt = expiryNum
    }

    return payload
  }

  return { lambda_handler }
}

module.exports = { createLambdaHandler }
