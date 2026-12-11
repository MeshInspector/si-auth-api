const {
  DynamoDBClient,
  GetItemCommand,
  PutItemCommand,
  UpdateItemCommand,
} = require("@aws-sdk/client-dynamodb")
const { marshall, unmarshall } = require("@aws-sdk/util-dynamodb")

const DDB = new DynamoDBClient({ region: process.env.AWS_REGION })
const DOMAIN_KEYS_TABLE_NAME = process.env.DOMAIN_KEYS_TABLE_NAME

async function save(dto, keyValue) {
  const { url, nonce, expiryAt } = dto
  const pk = createPk(url, nonce)
  const now = Math.floor(Date.now() / 1000)
  const item = {
    pk,
    url,
    keyValue,
	expiryAt,
    createdAt: now,
    updatedAt: now,
  }

  await DDB.send(
    new PutItemCommand({
      TableName: DOMAIN_KEYS_TABLE_NAME,
      Item: marshall(item, { removeUndefinedValues: true }),
      ConditionExpression: "attribute_not_exists(pk)",
    }),
  )
  return {
    url,
    nonce,
    key: keyValue,
    expiryAt: item.expiryAt,
    createdAt: now,
  }
}

async function updateKey(dto, keyValue) {
  const pk = createPk(dto.url, dto.nonce)
  const now = Math.floor(Date.now() / 1000)

  const updateExpression = "SET keyValue = :e, updatedAt = :u"
  const expressionAttributeValues = {
    ":u": { N: now.toString() },
    ":e": { S: keyValue },
  }

  await update(updateExpression, expressionAttributeValues, pk)
}

async function updateExpiryDate(dto, expiryAt) {
  const pk = createPk(dto.url, dto.nonce)
  const now = Math.floor(Date.now() / 1000)

  const updateExpression =
    expiryAt != null
      ? "SET expiryAt = :e, updatedAt = :u"
      : "SET updatedAt = :u REMOVE expiryAt"
  const expressionAttributeValues = { ":u": { N: now.toString() } }
  if (expiryAt != null) {
    expressionAttributeValues[":e"] = { N: expiryAt.toString() }
  }

  await update(updateExpression, expressionAttributeValues, pk)
}

async function update(updateExpression, expressionAttributeValues, pk) {
  const params = {
    TableName: DOMAIN_KEYS_TABLE_NAME,
    Key: marshall({ pk }),
    UpdateExpression: updateExpression,
    ExpressionAttributeValues: expressionAttributeValues,
    ConditionExpression: "attribute_exists(pk)",
    ReturnValues: "NONE",
  }
  await DDB.send(new UpdateItemCommand(params))
  return true
}

async function find(dto) {
  const pk = createPk(dto.url, dto.nonce)
  const params = {
    TableName: DOMAIN_KEYS_TABLE_NAME,
    Key: marshall({ pk }),
  }
  const resp = await DDB.send(new GetItemCommand(params))
  if (!resp.Item) {
    return null
  }

  const respItem = unmarshall(resp.Item)
  return {
    url: dto.url,
    nonce: dto.nonce,
    key: respItem.keyValue,
    expiryAt: respItem.expiryAt,
    createdAt: respItem.createdAt,
    updatedAt: respItem.updatedAt,
  }
}

function createPk(url, nonce) {
  if (!url || !nonce) {
    throw new Error("Both url and nonce are required")
  }
  return `${url}#${nonce}`
}

module.exports = { save, updateKey, updateExpiryDate, find }
