import os
import struct
import hashlib
from typing import Tuple, Optional
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography import x509
from cryptography.x509.oid import NameOID, ExtensionOID
import datetime


class CryptoUtils:
    """加密工具类，提供RSA、AES加密解密和X.509证书操作功能"""
    
    @staticmethod
    def generate_rsa_keypair(key_size: int = 2048) -> Tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey]:
        """生成RSA密钥对"""
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=key_size,
        )
        public_key = private_key.public_key()
        return private_key, public_key
    
    @staticmethod
    def rsa_encrypt(public_key: rsa.RSAPublicKey, data: bytes) -> bytes:
        """使用RSA公钥加密数据"""
        return public_key.encrypt(
            data,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
    
    @staticmethod
    def rsa_decrypt(private_key: rsa.RSAPrivateKey, encrypted_data: bytes) -> bytes:
        """使用RSA私钥解密数据"""
        return private_key.decrypt(
            encrypted_data,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
    
    @staticmethod
    def rsa_sign(private_key: rsa.RSAPrivateKey, data: bytes) -> bytes:
        """使用RSA私钥签名数据"""
        return private_key.sign(
            data,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
    
    @staticmethod
    def rsa_verify(public_key: rsa.RSAPublicKey, signature: bytes, data: bytes) -> bool:
        """使用RSA公钥验证签名"""
        try:
            public_key.verify(
                signature,
                data,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )
            return True
        except Exception:
            return False
    
    @staticmethod
    def generate_symmetric_key() -> bytes:
        """生成256位AES对称密钥"""
        return os.urandom(32)
    
    @staticmethod
    def aes_encrypt(key: bytes, data: bytes) -> bytes:
        """使用AES-GCM加密数据"""
        iv = os.urandom(12)  # GCM标准IV长度
        cipher = Cipher(algorithms.AES(key), modes.GCM(iv))
        encryptor = cipher.encryptor()
        ciphertext = encryptor.update(data) + encryptor.finalize()
        return iv + encryptor.tag + ciphertext
    
    @staticmethod
    def aes_decrypt(key: bytes, encrypted_data: bytes) -> bytes:
        """使用AES-GCM解密数据"""
        iv = encrypted_data[:12]
        tag = encrypted_data[12:28]
        ciphertext = encrypted_data[28:]
        cipher = Cipher(algorithms.AES(key), modes.GCM(iv, tag))
        decryptor = cipher.decryptor()
        return decryptor.update(ciphertext) + decryptor.finalize()
    
    @staticmethod
    def serialize_public_key(public_key: rsa.RSAPublicKey) -> bytes:
        """序列化RSA公钥为DER格式"""
        return public_key.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
    
    @staticmethod
    def deserialize_public_key(key_data: bytes) -> rsa.RSAPublicKey:
        """从DER格式反序列化RSA公钥"""
        return serialization.load_der_public_key(key_data)
    
    @staticmethod
    def serialize_private_key(private_key: rsa.RSAPrivateKey) -> bytes:
        """序列化RSA私钥为DER格式"""
        return private_key.private_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
    
    @staticmethod
    def deserialize_private_key(key_data: bytes) -> rsa.RSAPrivateKey:
        """从DER格式反序列化RSA私钥"""
        return serialization.load_der_private_key(key_data, password=None)
    
    @staticmethod
    def hash_data(data: bytes) -> bytes:
        """计算数据的SHA-256哈希"""
        return hashlib.sha256(data).digest()


class CertificateUtils:
    """X.509证书操作工具类"""
    
    @staticmethod
    def create_self_signed_certificate(
        private_key: rsa.RSAPrivateKey,
        subject_name: str,
        days_valid: int = 365
    ) -> x509.Certificate:
        """创建自签名证书"""
        public_key = private_key.public_key()
        
        subject = issuer = x509.Name([
            x509.NameAttribute(NameOID.COUNTRY_NAME, "CN"),
            x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "Beijing"),
            x509.NameAttribute(NameOID.LOCALITY_NAME, "Beijing"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "TPM Test"),
            x509.NameAttribute(NameOID.COMMON_NAME, subject_name),
        ])
        
        cert = x509.CertificateBuilder().subject_name(
            subject
        ).issuer_name(
            issuer
        ).public_key(
            public_key
        ).serial_number(
            x509.random_serial_number()
        ).not_valid_before(
            datetime.datetime.utcnow()
        ).not_valid_after(
            datetime.datetime.utcnow() + datetime.timedelta(days=days_valid)
        ).add_extension(
            x509.SubjectAlternativeName([
                x509.DNSName("localhost"),
            ]),
            critical=False,
        ).sign(private_key, hashes.SHA256())
        
        return cert
    
    @staticmethod
    def create_ca_signed_certificate(
        ca_private_key: rsa.RSAPrivateKey,
        ca_cert: x509.Certificate,
        public_key: rsa.RSAPublicKey,
        subject_name: str,
        days_valid: int = 365
    ) -> x509.Certificate:
        """使用CA私钥创建签名证书"""
        subject = x509.Name([
            x509.NameAttribute(NameOID.COUNTRY_NAME, "CN"),
            x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "Beijing"),
            x509.NameAttribute(NameOID.LOCALITY_NAME, "Beijing"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "TPM Test"),
            x509.NameAttribute(NameOID.COMMON_NAME, subject_name),
        ])
        
        cert = x509.CertificateBuilder().subject_name(
            subject
        ).issuer_name(
            ca_cert.subject
        ).public_key(
            public_key
        ).serial_number(
            x509.random_serial_number()
        ).not_valid_before(
            datetime.datetime.utcnow()
        ).not_valid_after(
            datetime.datetime.utcnow() + datetime.timedelta(days=days_valid)
        ).sign(ca_private_key, hashes.SHA256())
        
        return cert
    
    @staticmethod
    def verify_certificate(cert: x509.Certificate, ca_public_key: rsa.RSAPublicKey) -> bool:
        """验证证书签名"""
        try:
            ca_public_key.verify(
                cert.signature,
                cert.tbs_certificate_bytes,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH
                ),
                cert.signature_hash_algorithm
            )
            return True
        except Exception:
            return False
    
    @staticmethod
    def serialize_certificate(cert: x509.Certificate) -> bytes:
        """序列化证书为DER格式"""
        return cert.public_bytes(serialization.Encoding.DER)
    
    @staticmethod
    def deserialize_certificate(cert_data: bytes) -> x509.Certificate:
        """从DER格式反序列化证书"""
        return x509.load_der_x509_certificate(cert_data)
    
    @staticmethod
    def get_public_key_from_certificate(cert: x509.Certificate) -> rsa.RSAPublicKey:
        """从证书中提取公钥"""
        return cert.public_key()