#!/usr/bin/env python3
"""
生成AIK证书申请系统所需的测试证书和密钥文件
"""

import os
from crypto_utils import CryptoUtils, CertificateUtils


def generate_test_certificates():
    """生成所有测试需要的证书和密钥"""
    
    print("开始生成测试证书和密钥...")
    
    # 1. 生成CA证书和私钥
    print("1. 生成CA证书和私钥")
    ca_private_key, ca_public_key = CryptoUtils.generate_rsa_keypair()
    ca_certificate = CertificateUtils.create_self_signed_certificate(
        ca_private_key, "Test CA", 3650
    )
    
    # 保存CA私钥和证书
    with open('/workspace/ca_private_key.der', 'wb') as f:
        f.write(CryptoUtils.serialize_private_key(ca_private_key))
    
    with open('/workspace/ca_certificate.der', 'wb') as f:
        f.write(CertificateUtils.serialize_certificate(ca_certificate))
    
    print("   CA证书和私钥已保存")
    
    # 2. 生成服务器私钥
    print("2. 生成服务器私钥")
    server_private_key, server_public_key = CryptoUtils.generate_rsa_keypair()
    
    with open('/workspace/server_private_key.der', 'wb') as f:
        f.write(CryptoUtils.serialize_private_key(server_private_key))
    
    print("   服务器私钥已保存")
    
    # 3. 生成客户端EK证书和私钥
    print("3. 生成客户端EK证书和私钥")
    ek_private_key, ek_public_key = CryptoUtils.generate_rsa_keypair()
    ek_certificate = CertificateUtils.create_ca_signed_certificate(
        ca_private_key, ca_certificate, ek_public_key, "EK Certificate", 365
    )
    
    with open('/workspace/ek_private_key.der', 'wb') as f:
        f.write(CryptoUtils.serialize_private_key(ek_private_key))
    
    with open('/workspace/ek_certificate.der', 'wb') as f:
        f.write(CertificateUtils.serialize_certificate(ek_certificate))
    
    print("   EK证书和私钥已保存")
    
    # 4. 生成平台证书
    print("4. 生成平台证书")
    platform_private_key, platform_public_key = CryptoUtils.generate_rsa_keypair()
    platform_certificate = CertificateUtils.create_ca_signed_certificate(
        ca_private_key, ca_certificate, platform_public_key, "Platform Certificate", 365
    )
    
    with open('/workspace/platform_certificate.der', 'wb') as f:
        f.write(CertificateUtils.serialize_certificate(platform_certificate))
    
    print("   平台证书已保存")
    
    # 5. 生成一致性证书
    print("5. 生成一致性证书")
    conformance_private_key, conformance_public_key = CryptoUtils.generate_rsa_keypair()
    conformance_certificate = CertificateUtils.create_ca_signed_certificate(
        ca_private_key, ca_certificate, conformance_public_key, "Conformance Certificate", 365
    )
    
    with open('/workspace/conformance_certificate.der', 'wb') as f:
        f.write(CertificateUtils.serialize_certificate(conformance_certificate))
    
    print("   一致性证书已保存")
    
    # 6. 生成标准PCR值
    print("6. 生成标准PCR值")
    standard_pcr_value = os.urandom(20)  # 生成20字节的随机PCR值
    
    with open('/workspace/standard_pcr_value.bin', 'wb') as f:
        f.write(standard_pcr_value)
    
    print("   标准PCR值已保存")
    
    print("\n所有测试证书和密钥生成完成！")
    print("生成的文件列表：")
    print("- ca_private_key.der (CA私钥)")
    print("- ca_certificate.der (CA证书)")
    print("- server_private_key.der (服务器私钥)")
    print("- ek_private_key.der (EK私钥)")
    print("- ek_certificate.der (EK证书)")
    print("- platform_certificate.der (平台证书)")
    print("- conformance_certificate.der (一致性证书)")
    print("- standard_pcr_value.bin (标准PCR值)")
    
    # 输出PCR值用于验证
    print(f"\n标准PCR值 (hex): {standard_pcr_value.hex()}")


if __name__ == "__main__":
    generate_test_certificates()