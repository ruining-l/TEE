# AIK证书申请系统

这是一个完整的AIK（Attestation Identity Key）证书申请系统的Python实现，包括客户端申请流程和服务器端验证颁发流程。

## 系统概述

该系统实现了基于TPM的AIK证书申请协议，包含以下主要功能：

### 客户端功能
1. 生成RSA非对称密钥对AIK
2. 创建IDENTITY_CONTENTS结构，包含结构版本、TPM命令序号、Privadigest标签、AIK公钥
3. 使用AIK私钥对IDENTITY_CONTENTS结构进行签名，生成identityBinding
4. 创建IDENTITY_PROOF结构，包含identityBinding、基本信息、各种证书和PCR值
5. 使用对称密钥K1加密IDENTITY_PROOF，使用服务器公钥加密K1
6. 接收并处理服务器响应，验证并解密AIK证书

### 服务器端功能
1. 使用服务器私钥解密对称密钥K1
2. 使用K1解密IDENTITY_PROOF结构，验证identityBinding签名
3. 验证EK证书、平台证书、一致性证书
4. 验证PCR值是否与标准值一致
5. 生成新的AIK证书和随机对称密钥K2
6. 创建TPM_EK_BLOB结构，使用EK公钥加密
7. 将加密的AIK证书和TPM_EK_BLOB发送给客户端

## 文件结构

```
/workspace/
├── crypto_utils.py          # 加密工具模块
├── tpm_structures.py        # TPM数据结构定义
├── client.py                # 客户端实现
├── server.py                # 服务器端实现
├── generate_certificates.py # 测试证书生成脚本
├── test_aik_system.py       # 系统测试脚本
├── requirements.txt         # 项目依赖
└── README.md               # 项目说明
```

## 安装和运行

### 1. 安装依赖

```bash
pip install -r requirements.txt
```

### 2. 运行测试

#### 自动测试（推荐）
```bash
python test_aik_system.py
```

这将自动生成测试证书、启动服务器、运行客户端并验证结果。

#### 手动测试

生成测试证书：
```bash
python test_aik_system.py generate
```

启动服务器（在一个终端）：
```bash
python test_aik_system.py server
```

启动客户端（在另一个终端）：
```bash
python test_aik_system.py client
```

## 技术实现细节

### 加密算法
- **非对称加密**: RSA-2048，使用OAEP填充
- **对称加密**: AES-256-GCM
- **签名算法**: RSA-PSS with SHA-256
- **哈希算法**: SHA-256

### 数据结构

#### IDENTITY_CONTENTS
- 结构版本 (4字节)
- TPM命令序号 (4字节)
- Privadigest标签 (4字节)
- AIK公钥长度 (4字节)
- AIK公钥 (DER格式)

#### IDENTITY_PROOF
- identityBinding长度 (4字节)
- identityBinding签名
- IDENTITY_CONTENTS所有字段
- EK证书 (DER格式)
- 平台证书 (DER格式)
- 一致性证书 (DER格式)
- PCR值 (20字节)

#### TPM_EK_BLOB
- AIK公钥哈希 (32字节 SHA-256)
- 对称密钥K2长度 (4字节)
- 对称密钥K2
- 标准PCR值 (20字节)

### 网络通信
- 使用TCP Socket进行通信
- 自定义协议：4字节长度前缀 + JSON格式数据
- 支持多客户端并发连接

## 证书文件

系统运行时会生成以下证书和密钥文件：

### 服务器端
- `ca_private_key.der`: CA私钥
- `ca_certificate.der`: CA证书
- `server_private_key.der`: 服务器私钥
- `standard_pcr_value.bin`: 标准PCR值

### 客户端
- `ek_private_key.der`: EK私钥
- `ek_certificate.der`: EK证书
- `platform_certificate.der`: 平台证书
- `conformance_certificate.der`: 一致性证书

### 生成的文件
- `aik_certificate.der`: 申请成功的AIK证书
- `aik_private_key.der`: AIK私钥

## 安全特性

1. **端到端加密**: 使用多层加密保护数据传输
2. **数字签名验证**: 验证数据完整性和身份
3. **证书链验证**: 验证客户端证书的有效性
4. **PCR值验证**: 确保平台配置的完整性
5. **随机数使用**: 使用加密级随机数生成密钥

## 注意事项

- 这是一个测试实现，仅用于学习和演示目的
- 生产环境中应该使用真实的TPM硬件和证书
- 证书验证逻辑在此实现中有所简化
- 实际部署时需要考虑更多的安全和性能因素

## 测试结果验证

成功运行后，系统会生成：
- AIK证书文件 (`aik_certificate.der`)
- AIK私钥文件 (`aik_private_key.der`)

可以使用OpenSSL工具查看证书内容：
```bash
openssl x509 -in aik_certificate.der -inform DER -text -noout
```