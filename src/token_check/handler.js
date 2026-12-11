const { LambdaClient } = require("@aws-sdk/client-lambda")
const { createLambdaHandler } = require("./service")

const LAMBDA_CLIENT = new LambdaClient({ region: "us-east-1" })
const DOMAIN_KEY_LAMBDA_NAME = "embed-mesh-inspector-domain-key"
const UNAUTHORIZED_RESPONSE = { status: "401", body: "bad request" }
const SECRET_KEY = process.env.TOKEN_SECRET_KEY

const { lambda_handler } = createLambdaHandler({
  lambdaClient: LAMBDA_CLIENT,
  domainKeyLambdaName: DOMAIN_KEY_LAMBDA_NAME,
  secretKey: SECRET_KEY,
  unauthorizedResponse: UNAUTHORIZED_RESPONSE,
})

exports.lambda_handler = lambda_handler
