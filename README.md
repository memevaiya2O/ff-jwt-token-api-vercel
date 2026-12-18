<div align="center">

# 🔑 Free Fire OB56 JWT Token Extractor API

[![Free Fire OB56](https://img.shields.io/badge/Free_Fire-OB56_JWT-FF6600?style=for-the-badge&logo=garena&logoColor=white)](https://t.me/TribhujBhai)
[![Python Version](https://img.shields.io/badge/Python-3.9%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://python.org)
[![Vercel Deployed](https://img.shields.io/badge/Vercel-Ready-000000?style=for-the-badge&logo=vercel&logoColor=white)](https://vercel.com)
[![License](https://img.shields.io/badge/License-MIT-4CAF50?style=for-the-badge)](LICENSE)
[![Telegram Support](https://img.shields.io/badge/Telegram-@TribhujBhai-26A5E4?style=for-the-badge&logo=telegram&logoColor=white)](https://t.me/TribhujBhai)

*Fast, secure, and reliable REST API for generating Garena Free Fire OB56 OAuth access tokens and JWT session tokens for bot creation, match tools, and server integrations.*

[Features](#-key-features) • [Endpoints](#-api-endpoints) • [Code Examples](#-integration-examples) • [JSON Schema](#-response-schema) • [Deployment](#-vercel-deployment) • [Developer](#-developer--support)

</div>

---

## 📌 Keywords & Metadata
`free-fire-jwt-api` `ff-token-generator` `garena-free-fire-ob56-jwt` `ff-oauth-token` `free-fire-bot-jwt` `vercel-jwt-api` `free-fire-api-ob56` `riad-vai`

---

## ✨ Key Features

- ⚡ **Direct Garena MajorLogin Authentication**: Authenticates against official Garena OAuth and MajorLogin endpoints for OB56.
- 🔐 **Dual Token Output**: Returns both Garena MSDK Access Token and Free Fire Session JWT Token.
- 🌍 **Multi-Region Support**: Supports Bangladesh (`BD`), India (`IND`), Middle East (`ME`), Singapore (`SG`), and international regions.
- 🚀 **Vercel Serverless Ready**: Optimized for serverless edge deployment with low latency (<1s).

---

## ⚡ API Endpoints

### 1. Health Check
```http
GET /
```

---

### 2. Extract JWT Token
```http
GET /jwt?uid={uid}&pass={password}&region=BD
```
*Alternative via POST request:*
```http
POST /jwt
Content-Type: application/json

{
  "uid": "1000671234",
  "pass": "YourPasswordHere",
  "region": "BD"
}
```

---

## 💻 Integration Examples

### cURL
```bash
curl -X GET "https://ff-jwt-token-api-ob56.vercel.app/jwt?uid=1000671234&pass=SecretPassword&region=BD"
```

### Python
```python
import requests

url = "https://ff-jwt-token-api-ob56.vercel.app/jwt"
params = {
    "uid": "1000671234",
    "pass": "SecretPassword",
    "region": "BD"
}
response = requests.get(url, params=params).json()

print(f"UID: {response['uid']}")
print(f"JWT Token: {response['jwt_token']}")
```

---

## 📋 Response Schema

```json
{
  "status": "success",
  "developer": "riad vai",
  "telegram": "https://t.me/TribhujBhai",
  "uid": "1000671234",
  "region": "BD",
  "version": "OB56",
  "access_token": "garena_access_token_here",
  "jwt_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."
}
```

---

## 👨‍💻 Developer & Support

- **Developer**: [riad vai](https://t.me/TribhujBhai)
- **Telegram**: [https://t.me/TribhujBhai](https://t.me/TribhujBhai)
- **Repository**: [ff-jwt-api-vercel](https://github.com/memevaiya2O/ff-jwt-api-vercel)
