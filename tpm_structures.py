import struct
from typing import List, Optional
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography import x509
from crypto_utils import CryptoUtils, CertificateUtils


class IdentityContents:
    """IDENTITY_CONTENTS结构"""
    
    def __init__(self, version: int, command_ordinal: int, privadigest_tag: int, aik_public_key: rsa.RSAPublicKey):
        self.version = version
        self.command_ordinal = command_ordinal
        self.privadigest_tag = privadigest_tag
        self.aik_public_key = aik_public_key
    
    def serialize(self) -> bytes:
        """序列化为字节数据"""
        # 序列化结构：版本(4字节) + 命令序号(4字节) + Privadigest标签(4字节) + AIK公钥
        aik_key_der = CryptoUtils.serialize_public_key(self.aik_public_key)
        aik_key_len = len(aik_key_der)
        
        data = struct.pack('>III', self.version, self.command_ordinal, self.privadigest_tag)
        data += struct.pack('>I', aik_key_len)
        data += aik_key_der
        
        return data
    
    @classmethod
    def deserialize(cls, data: bytes) -> 'IdentityContents':
        """从字节数据反序列化"""
        if len(data) < 16:  # 至少需要4个4字节的字段
            raise ValueError("数据长度不足")
        
        version, command_ordinal, privadigest_tag, aik_key_len = struct.unpack('>IIII', data[:16])
        
        if len(data) < 16 + aik_key_len:
            raise ValueError("AIK公钥数据长度不足")
        
        aik_key_der = data[16:16 + aik_key_len]
        aik_public_key = CryptoUtils.deserialize_public_key(aik_key_der)
        
        return cls(version, command_ordinal, privadigest_tag, aik_public_key)


class IdentityProof:
    """IDENTITY_PROOF结构"""
    
    def __init__(self, 
                 identity_binding: bytes,
                 version: int,
                 command_ordinal: int,
                 privadigest_tag: int,
                 aik_public_key: rsa.RSAPublicKey,
                 ek_certificate: x509.Certificate,
                 platform_certificate: x509.Certificate,
                 conformance_certificate: x509.Certificate,
                 pcr_value: bytes):
        self.identity_binding = identity_binding
        self.version = version
        self.command_ordinal = command_ordinal
        self.privadigest_tag = privadigest_tag
        self.aik_public_key = aik_public_key
        self.ek_certificate = ek_certificate
        self.platform_certificate = platform_certificate
        self.conformance_certificate = conformance_certificate
        self.pcr_value = pcr_value
    
    def serialize(self) -> bytes:
        """序列化为字节数据"""
        # identity_binding长度 + identity_binding
        binding_len = len(self.identity_binding)
        data = struct.pack('>I', binding_len)
        data += self.identity_binding
        
        # 基本字段
        data += struct.pack('>III', self.version, self.command_ordinal, self.privadigest_tag)
        
        # AIK公钥
        aik_key_der = CryptoUtils.serialize_public_key(self.aik_public_key)
        data += struct.pack('>I', len(aik_key_der))
        data += aik_key_der
        
        # EK证书
        ek_cert_der = CertificateUtils.serialize_certificate(self.ek_certificate)
        data += struct.pack('>I', len(ek_cert_der))
        data += ek_cert_der
        
        # 平台证书
        platform_cert_der = CertificateUtils.serialize_certificate(self.platform_certificate)
        data += struct.pack('>I', len(platform_cert_der))
        data += platform_cert_der
        
        # 一致性证书
        conformance_cert_der = CertificateUtils.serialize_certificate(self.conformance_certificate)
        data += struct.pack('>I', len(conformance_cert_der))
        data += conformance_cert_der
        
        # PCR值（固定20字节）
        if len(self.pcr_value) != 20:
            raise ValueError("PCR值必须是20字节")
        data += self.pcr_value
        
        return data
    
    @classmethod
    def deserialize(cls, data: bytes) -> 'IdentityProof':
        """从字节数据反序列化"""
        offset = 0
        
        # identity_binding
        if len(data) < offset + 4:
            raise ValueError("数据长度不足")
        binding_len = struct.unpack('>I', data[offset:offset+4])[0]
        offset += 4
        
        if len(data) < offset + binding_len:
            raise ValueError("identity_binding数据长度不足")
        identity_binding = data[offset:offset+binding_len]
        offset += binding_len
        
        # 基本字段
        if len(data) < offset + 12:
            raise ValueError("基本字段数据长度不足")
        version, command_ordinal, privadigest_tag = struct.unpack('>III', data[offset:offset+12])
        offset += 12
        
        # AIK公钥
        if len(data) < offset + 4:
            raise ValueError("AIK公钥长度字段数据不足")
        aik_key_len = struct.unpack('>I', data[offset:offset+4])[0]
        offset += 4
        
        if len(data) < offset + aik_key_len:
            raise ValueError("AIK公钥数据长度不足")
        aik_key_der = data[offset:offset+aik_key_len]
        aik_public_key = CryptoUtils.deserialize_public_key(aik_key_der)
        offset += aik_key_len
        
        # EK证书
        if len(data) < offset + 4:
            raise ValueError("EK证书长度字段数据不足")
        ek_cert_len = struct.unpack('>I', data[offset:offset+4])[0]
        offset += 4
        
        if len(data) < offset + ek_cert_len:
            raise ValueError("EK证书数据长度不足")
        ek_cert_der = data[offset:offset+ek_cert_len]
        ek_certificate = CertificateUtils.deserialize_certificate(ek_cert_der)
        offset += ek_cert_len
        
        # 平台证书
        if len(data) < offset + 4:
            raise ValueError("平台证书长度字段数据不足")
        platform_cert_len = struct.unpack('>I', data[offset:offset+4])[0]
        offset += 4
        
        if len(data) < offset + platform_cert_len:
            raise ValueError("平台证书数据长度不足")
        platform_cert_der = data[offset:offset+platform_cert_len]
        platform_certificate = CertificateUtils.deserialize_certificate(platform_cert_der)
        offset += platform_cert_len
        
        # 一致性证书
        if len(data) < offset + 4:
            raise ValueError("一致性证书长度字段数据不足")
        conformance_cert_len = struct.unpack('>I', data[offset:offset+4])[0]
        offset += 4
        
        if len(data) < offset + conformance_cert_len:
            raise ValueError("一致性证书数据长度不足")
        conformance_cert_der = data[offset:offset+conformance_cert_len]
        conformance_certificate = CertificateUtils.deserialize_certificate(conformance_cert_der)
        offset += conformance_cert_len
        
        # PCR值
        if len(data) < offset + 20:
            raise ValueError("PCR值数据长度不足")
        pcr_value = data[offset:offset+20]
        
        return cls(identity_binding, version, command_ordinal, privadigest_tag,
                   aik_public_key, ek_certificate, platform_certificate,
                   conformance_certificate, pcr_value)


class TpmEkBlob:
    """TPM_EK_BLOB结构"""
    
    def __init__(self, aik_public_key_hash: bytes, symmetric_key: bytes, standard_pcr_value: bytes):
        self.aik_public_key_hash = aik_public_key_hash
        self.symmetric_key = symmetric_key
        self.standard_pcr_value = standard_pcr_value
    
    def serialize(self) -> bytes:
        """序列化为字节数据"""
        # AIK公钥哈希（32字节SHA-256）
        if len(self.aik_public_key_hash) != 32:
            raise ValueError("AIK公钥哈希必须是32字节")
        data = self.aik_public_key_hash
        
        # 对称密钥长度 + 对称密钥
        data += struct.pack('>I', len(self.symmetric_key))
        data += self.symmetric_key
        
        # 标准PCR值（20字节）
        if len(self.standard_pcr_value) != 20:
            raise ValueError("标准PCR值必须是20字节")
        data += self.standard_pcr_value
        
        return data
    
    @classmethod
    def deserialize(cls, data: bytes) -> 'TpmEkBlob':
        """从字节数据反序列化"""
        if len(data) < 32:
            raise ValueError("AIK公钥哈希数据长度不足")
        
        # AIK公钥哈希
        aik_public_key_hash = data[:32]
        offset = 32
        
        # 对称密钥
        if len(data) < offset + 4:
            raise ValueError("对称密钥长度字段数据不足")
        key_len = struct.unpack('>I', data[offset:offset+4])[0]
        offset += 4
        
        if len(data) < offset + key_len:
            raise ValueError("对称密钥数据长度不足")
        symmetric_key = data[offset:offset+key_len]
        offset += key_len
        
        # 标准PCR值
        if len(data) < offset + 20:
            raise ValueError("标准PCR值数据长度不足")
        standard_pcr_value = data[offset:offset+20]
        
        return cls(aik_public_key_hash, symmetric_key, standard_pcr_value)