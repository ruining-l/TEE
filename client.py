import socket
import os
import json
from typing import Tuple, Optional
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography import x509

from crypto_utils import CryptoUtils, CertificateUtils
from tpm_structures import IdentityContents, IdentityProof, TpmEkBlob


class AIKClient:
    """AIK证书申请客户端"""
    
    def __init__(self, server_host: str = 'localhost', server_port: int = 8888):
        self.server_host = server_host
        self.server_port = server_port
        self.socket = None
        
        # 客户端预置的证书和密钥
        self.ek_private_key = None
        self.ek_certificate = None
        self.platform_certificate = None
        self.conformance_certificate = None
        self.pcr_value = None  # 将从文件加载PCR值
        
        # AIK密钥对（将在证书申请过程中生成）
        self.aik_private_key = None
        self.aik_public_key = None
        
        # 证书申请过程中获得的数据
        self.server_public_key = None
        self.aik_certificate = None
    
    def load_certificates(self, ek_cert_path: str, platform_cert_path: str, 
                         conformance_cert_path: str, ek_key_path: str):
        """加载预置的证书和EK私钥"""
        try:
            # 加载EK证书
            with open(ek_cert_path, 'rb') as f:
                self.ek_certificate = CertificateUtils.deserialize_certificate(f.read())
            
            # 加载平台证书
            with open(platform_cert_path, 'rb') as f:
                self.platform_certificate = CertificateUtils.deserialize_certificate(f.read())
            
            # 加载一致性证书
            with open(conformance_cert_path, 'rb') as f:
                self.conformance_certificate = CertificateUtils.deserialize_certificate(f.read())
            
            # 加载EK私钥
            with open(ek_key_path, 'rb') as f:
                self.ek_private_key = CryptoUtils.deserialize_private_key(f.read())
            
            # 加载标准PCR值
            with open('/workspace/standard_pcr_value.bin', 'rb') as f:
                self.pcr_value = f.read()
            
            print("证书和密钥加载成功")
            return True
            
        except Exception as e:
            print(f"加载证书和密钥失败: {e}")
            return False
    
    def connect_to_server(self) -> bool:
        """连接到服务器"""
        try:
            self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.socket.connect((self.server_host, self.server_port))
            print(f"已连接到服务器 {self.server_host}:{self.server_port}")
            return True
        except Exception as e:
            print(f"连接服务器失败: {e}")
            return False
    
    def disconnect(self):
        """断开与服务器的连接"""
        if self.socket:
            self.socket.close()
            self.socket = None
            print("已断开与服务器的连接")
    
    def send_data(self, data: bytes) -> bool:
        """发送数据到服务器"""
        try:
            # 先发送数据长度，再发送数据
            data_len = len(data)
            self.socket.send(data_len.to_bytes(4, byteorder='big'))
            self.socket.send(data)
            return True
        except Exception as e:
            print(f"发送数据失败: {e}")
            return False
    
    def receive_data(self) -> Optional[bytes]:
        """从服务器接收数据"""
        try:
            # 先接收数据长度
            len_bytes = self.socket.recv(4)
            if len(len_bytes) != 4:
                return None
            
            data_len = int.from_bytes(len_bytes, byteorder='big')
            
            # 接收实际数据
            data = b''
            while len(data) < data_len:
                chunk = self.socket.recv(data_len - len(data))
                if not chunk:
                    return None
                data += chunk
            
            return data
            
        except Exception as e:
            print(f"接收数据失败: {e}")
            return None
    
    def request_aik_certificate(self) -> bool:
        """申请AIK证书的主流程"""
        if not self.connect_to_server():
            return False
        
        try:
            # 第一步：发送AIK证书申请请求
            print("第一步：发送AIK证书申请请求")
            request = {"type": "aik_certificate_request"}
            request_data = json.dumps(request).encode('utf-8')
            
            if not self.send_data(request_data):
                return False
            
            # 第二步：接收服务器公钥
            print("第二步：接收服务器公钥")
            response_data = self.receive_data()
            if not response_data:
                return False
            
            response = json.loads(response_data.decode('utf-8'))
            if response.get("type") != "server_public_key":
                print(f"意外的响应类型: {response.get('type')}")
                return False
            
            server_pubkey_der = bytes.fromhex(response["public_key"])
            self.server_public_key = CryptoUtils.deserialize_public_key(server_pubkey_der)
            print("服务器公钥接收成功")
            
            # 第三步：生成AIK密钥对并创建证书申请数据
            print("第三步：生成AIK密钥对并创建证书申请数据")
            if not self._generate_aik_keypair():
                return False
            
            if not self._create_and_send_identity_proof():
                return False
            
            # 第四步：接收服务器响应（加密的AIK证书和TPM_EK_BLOB）
            print("第四步：接收服务器响应")
            cert_response_data = self.receive_data()
            if not cert_response_data:
                return False
            
            cert_response = json.loads(cert_response_data.decode('utf-8'))
            if cert_response.get("type") != "aik_certificate_response":
                print(f"意外的响应类型: {cert_response.get('type')}")
                return False
            
            # 第五步：处理接收到的数据
            print("第五步：处理接收到的AIK证书")
            if not self._process_certificate_response(cert_response):
                return False
            
            print("AIK证书申请成功完成！")
            return True
            
        except Exception as e:
            print(f"AIK证书申请过程中发生错误: {e}")
            return False
        finally:
            self.disconnect()
    
    def _generate_aik_keypair(self) -> bool:
        """生成AIK密钥对"""
        try:
            self.aik_private_key, self.aik_public_key = CryptoUtils.generate_rsa_keypair()
            print("AIK密钥对生成成功")
            return True
        except Exception as e:
            print(f"生成AIK密钥对失败: {e}")
            return False
    
    def _create_and_send_identity_proof(self) -> bool:
        """创建并发送IDENTITY_PROOF结构"""
        try:
            # 创建IDENTITY_CONTENTS结构
            identity_contents = IdentityContents(
                version=1,
                command_ordinal=0x101,  # TPM命令序号
                privadigest_tag=0x1001,  # Privadigest标签
                aik_public_key=self.aik_public_key
            )
            
            # 使用AIK私钥对IDENTITY_CONTENTS签名得到identityBinding
            contents_data = identity_contents.serialize()
            identity_binding = CryptoUtils.rsa_sign(self.aik_private_key, contents_data)
            
            # 创建IDENTITY_PROOF结构
            identity_proof = IdentityProof(
                identity_binding=identity_binding,
                version=identity_contents.version,
                command_ordinal=identity_contents.command_ordinal,
                privadigest_tag=identity_contents.privadigest_tag,
                aik_public_key=self.aik_public_key,
                ek_certificate=self.ek_certificate,
                platform_certificate=self.platform_certificate,
                conformance_certificate=self.conformance_certificate,
                pcr_value=self.pcr_value
            )
            
            # 序列化IDENTITY_PROOF
            proof_data = identity_proof.serialize()
            
            # 生成对称密钥K1并加密IDENTITY_PROOF
            k1 = CryptoUtils.generate_symmetric_key()
            encrypted_proof = CryptoUtils.aes_encrypt(k1, proof_data)
            
            # 使用服务器公钥加密K1
            encrypted_k1 = CryptoUtils.rsa_encrypt(self.server_public_key, k1)
            
            # 发送加密的数据到服务器
            request = {
                "type": "identity_proof",
                "encrypted_proof": encrypted_proof.hex(),
                "encrypted_key": encrypted_k1.hex()
            }
            request_data = json.dumps(request).encode('utf-8')
            
            if not self.send_data(request_data):
                return False
            
            print("IDENTITY_PROOF数据发送成功")
            return True
            
        except Exception as e:
            print(f"创建和发送IDENTITY_PROOF失败: {e}")
            return False
    
    def _process_certificate_response(self, response: dict) -> bool:
        """处理服务器返回的证书响应"""
        try:
            # 获取加密的AIK证书和TPM_EK_BLOB
            encrypted_aik_cert = bytes.fromhex(response["encrypted_aik_certificate"])
            encrypted_ek_blob = bytes.fromhex(response["encrypted_ek_blob"])
            
            # 使用EK私钥解密TPM_EK_BLOB
            ek_blob_data = CryptoUtils.rsa_decrypt(self.ek_private_key, encrypted_ek_blob)
            ek_blob = TpmEkBlob.deserialize(ek_blob_data)
            
            # 验证AIK公钥哈希
            aik_pubkey_der = CryptoUtils.serialize_public_key(self.aik_public_key)
            expected_hash = CryptoUtils.hash_data(aik_pubkey_der)
            
            if ek_blob.aik_public_key_hash != expected_hash:
                print("AIK公钥哈希验证失败")
                return False
            
            print("AIK公钥哈希验证成功")
            
            # 验证PCR值
            if ek_blob.standard_pcr_value != self.pcr_value:
                print("PCR值验证失败")
                print(f"服务器标准PCR值: {ek_blob.standard_pcr_value.hex()}")
                print(f"客户端PCR值: {self.pcr_value.hex()}")
                return False
            
            print("PCR值验证成功")
            
            # 使用K2解密AIK证书
            aik_cert_data = CryptoUtils.aes_decrypt(ek_blob.symmetric_key, encrypted_aik_cert)
            self.aik_certificate = CertificateUtils.deserialize_certificate(aik_cert_data)
            
            print("AIK证书解密成功")
            
            # 保存AIK证书到文件
            self._save_aik_certificate()
            
            return True
            
        except Exception as e:
            print(f"处理证书响应失败: {e}")
            return False
    
    def _save_aik_certificate(self):
        """保存AIK证书和私钥到文件"""
        try:
            # 保存AIK证书
            cert_data = CertificateUtils.serialize_certificate(self.aik_certificate)
            with open('/workspace/aik_certificate.der', 'wb') as f:
                f.write(cert_data)
            
            # 保存AIK私钥
            key_data = CryptoUtils.serialize_private_key(self.aik_private_key)
            with open('/workspace/aik_private_key.der', 'wb') as f:
                f.write(key_data)
            
            print("AIK证书和私钥已保存到文件")
            
        except Exception as e:
            print(f"保存AIK证书失败: {e}")


def main():
    """客户端主程序"""
    client = AIKClient()
    
    # 加载预置的证书和密钥
    if not client.load_certificates(
        '/workspace/ek_certificate.der',
        '/workspace/platform_certificate.der',
        '/workspace/conformance_certificate.der',
        '/workspace/ek_private_key.der'
    ):
        return
    
    # 申请AIK证书
    client.request_aik_certificate()


if __name__ == "__main__":
    main()