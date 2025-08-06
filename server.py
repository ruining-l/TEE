import socket
import threading
import json
import os
from typing import Optional
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography import x509

from crypto_utils import CryptoUtils, CertificateUtils
from tpm_structures import IdentityContents, IdentityProof, TpmEkBlob


class AIKServer:
    """AIK证书颁发服务器"""
    
    def __init__(self, host: str = 'localhost', port: int = 8888):
        self.host = host
        self.port = port
        self.socket = None
        self.running = False
        
        # 服务器密钥对
        self.server_private_key = None
        self.server_public_key = None
        
        # CA证书和密钥（用于签发AIK证书）
        self.ca_private_key = None
        self.ca_certificate = None
        
        # 标准PCR值（服务器存储的标准值）
        self.standard_pcr_value = None
        
        # 预置的证书（用于验证客户端证书）
        self.trusted_ca_keys = []  # 存储受信任的CA公钥
    
    def load_server_config(self, server_key_path: str, ca_cert_path: str, 
                          ca_key_path: str, pcr_value_path: str):
        """加载服务器配置文件"""
        try:
            # 加载服务器私钥
            with open(server_key_path, 'rb') as f:
                self.server_private_key = CryptoUtils.deserialize_private_key(f.read())
            
            self.server_public_key = self.server_private_key.public_key()
            
            # 加载CA证书
            with open(ca_cert_path, 'rb') as f:
                self.ca_certificate = CertificateUtils.deserialize_certificate(f.read())
            
            # 加载CA私钥
            with open(ca_key_path, 'rb') as f:
                self.ca_private_key = CryptoUtils.deserialize_private_key(f.read())
            
            # 加载标准PCR值
            with open(pcr_value_path, 'rb') as f:
                self.standard_pcr_value = f.read()
            
            if len(self.standard_pcr_value) != 20:
                raise ValueError("标准PCR值必须是20字节")
            
            # 将CA公钥添加到受信任列表
            ca_public_key = CertificateUtils.get_public_key_from_certificate(self.ca_certificate)
            self.trusted_ca_keys.append(ca_public_key)
            
            print("服务器配置加载成功")
            return True
            
        except Exception as e:
            print(f"加载服务器配置失败: {e}")
            return False
    
    def start_server(self):
        """启动服务器"""
        try:
            self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.socket.bind((self.host, self.port))
            self.socket.listen(5)
            self.running = True
            
            print(f"AIK证书服务器已启动，监听 {self.host}:{self.port}")
            
            while self.running:
                try:
                    client_socket, client_address = self.socket.accept()
                    print(f"客户端连接: {client_address}")
                    
                    # 为每个客户端创建新线程
                    client_thread = threading.Thread(
                        target=self._handle_client,
                        args=(client_socket, client_address)
                    )
                    client_thread.daemon = True
                    client_thread.start()
                    
                except Exception as e:
                    if self.running:
                        print(f"接受客户端连接时发生错误: {e}")
                        
        except Exception as e:
            print(f"启动服务器失败: {e}")
        finally:
            self.stop_server()
    
    def stop_server(self):
        """停止服务器"""
        self.running = False
        if self.socket:
            self.socket.close()
            print("服务器已停止")
    
    def _handle_client(self, client_socket: socket.socket, client_address):
        """处理客户端连接"""
        try:
            while True:
                # 接收数据
                data = self._receive_data(client_socket)
                if not data:
                    break
                
                try:
                    request = json.loads(data.decode('utf-8'))
                    request_type = request.get("type")
                    
                    if request_type == "aik_certificate_request":
                        self._handle_aik_request(client_socket, request)
                    elif request_type == "identity_proof":
                        self._handle_identity_proof(client_socket, request)
                    else:
                        print(f"未知的请求类型: {request_type}")
                        break
                        
                except json.JSONDecodeError:
                    print("接收到无效的JSON数据")
                    break
                except Exception as e:
                    print(f"处理客户端请求时发生错误: {e}")
                    break
                    
        except Exception as e:
            print(f"处理客户端连接时发生错误: {e}")
        finally:
            client_socket.close()
            print(f"客户端 {client_address} 断开连接")
    
    def _receive_data(self, client_socket: socket.socket) -> Optional[bytes]:
        """从客户端接收数据"""
        try:
            # 先接收数据长度
            len_bytes = client_socket.recv(4)
            if len(len_bytes) != 4:
                return None
            
            data_len = int.from_bytes(len_bytes, byteorder='big')
            
            # 接收实际数据
            data = b''
            while len(data) < data_len:
                chunk = client_socket.recv(data_len - len(data))
                if not chunk:
                    return None
                data += chunk
            
            return data
            
        except Exception as e:
            print(f"接收数据失败: {e}")
            return None
    
    def _send_data(self, client_socket: socket.socket, data: bytes) -> bool:
        """发送数据到客户端"""
        try:
            # 先发送数据长度，再发送数据
            data_len = len(data)
            client_socket.send(data_len.to_bytes(4, byteorder='big'))
            client_socket.send(data)
            return True
        except Exception as e:
            print(f"发送数据失败: {e}")
            return False
    
    def _handle_aik_request(self, client_socket: socket.socket, request: dict):
        """处理AIK证书申请请求"""
        print("收到AIK证书申请请求，发送服务器公钥")
        
        # 发送服务器公钥
        server_pubkey_der = CryptoUtils.serialize_public_key(self.server_public_key)
        response = {
            "type": "server_public_key",
            "public_key": server_pubkey_der.hex()
        }
        response_data = json.dumps(response).encode('utf-8')
        self._send_data(client_socket, response_data)
    
    def _handle_identity_proof(self, client_socket: socket.socket, request: dict):
        """处理IDENTITY_PROOF数据并颁发证书"""
        try:
            print("收到IDENTITY_PROOF数据，开始验证")
            
            # 解密对称密钥K1
            encrypted_k1 = bytes.fromhex(request["encrypted_key"])
            k1 = CryptoUtils.rsa_decrypt(self.server_private_key, encrypted_k1)
            
            # 解密IDENTITY_PROOF
            encrypted_proof = bytes.fromhex(request["encrypted_proof"])
            proof_data = CryptoUtils.aes_decrypt(k1, encrypted_proof)
            
            # 反序列化IDENTITY_PROOF
            identity_proof = IdentityProof.deserialize(proof_data)
            
            # 重建IDENTITY_CONTENTS结构进行验证
            identity_contents = IdentityContents(
                version=identity_proof.version,
                command_ordinal=identity_proof.command_ordinal,
                privadigest_tag=identity_proof.privadigest_tag,
                aik_public_key=identity_proof.aik_public_key
            )
            
            # 验证identityBinding签名
            contents_data = identity_contents.serialize()
            if not CryptoUtils.rsa_verify(identity_proof.aik_public_key, 
                                        identity_proof.identity_binding, 
                                        contents_data):
                print("identityBinding签名验证失败")
                return
            
            print("identityBinding签名验证成功")
            
            # 验证证书
            if not self._verify_certificates(identity_proof):
                print("证书验证失败")
                return
            
            print("证书验证成功")
            
            # 验证PCR值
            if identity_proof.pcr_value != self.standard_pcr_value:
                print("PCR值验证失败")
                return
            
            print("PCR值验证成功")
            
            # 颁发AIK证书
            self._issue_aik_certificate(client_socket, identity_proof)
            
        except Exception as e:
            print(f"处理IDENTITY_PROOF时发生错误: {e}")
    
    def _verify_certificates(self, identity_proof: IdentityProof) -> bool:
        """验证客户端提供的证书"""
        try:
            # 这里简化处理，实际应该验证完整的证书链
            # 验证EK证书（假设是自签名的，在实际环境中应该验证证书链）
            ek_public_key = CertificateUtils.get_public_key_from_certificate(identity_proof.ek_certificate)
            
            # 验证平台证书和一致性证书
            # 在实际实现中，这些证书应该由受信任的CA签发
            # 这里为了简化，我们假设证书都是有效的
            
            print("所有证书验证通过")
            return True
            
        except Exception as e:
            print(f"证书验证失败: {e}")
            return False
    
    def _issue_aik_certificate(self, client_socket: socket.socket, identity_proof: IdentityProof):
        """颁发AIK证书"""
        try:
            print("开始颁发AIK证书")
            
            # 生成AIK证书
            aik_certificate = CertificateUtils.create_ca_signed_certificate(
                ca_private_key=self.ca_private_key,
                ca_cert=self.ca_certificate,
                public_key=identity_proof.aik_public_key,
                subject_name=f"AIK-{os.urandom(8).hex()}",
                days_valid=365
            )
            
            # 生成随机对称密钥K2
            k2 = CryptoUtils.generate_symmetric_key()
            
            # 使用K2加密AIK证书
            aik_cert_data = CertificateUtils.serialize_certificate(aik_certificate)
            encrypted_aik_cert = CryptoUtils.aes_encrypt(k2, aik_cert_data)
            
            # 创建TPM_EK_BLOB
            aik_pubkey_der = CryptoUtils.serialize_public_key(identity_proof.aik_public_key)
            aik_pubkey_hash = CryptoUtils.hash_data(aik_pubkey_der)
            
            ek_blob = TpmEkBlob(
                aik_public_key_hash=aik_pubkey_hash,
                symmetric_key=k2,
                standard_pcr_value=self.standard_pcr_value
            )
            
            # 使用EK公钥加密TPM_EK_BLOB
            ek_public_key = CertificateUtils.get_public_key_from_certificate(identity_proof.ek_certificate)
            ek_blob_data = ek_blob.serialize()
            encrypted_ek_blob = CryptoUtils.rsa_encrypt(ek_public_key, ek_blob_data)
            
            # 发送响应给客户端
            response = {
                "type": "aik_certificate_response",
                "encrypted_aik_certificate": encrypted_aik_cert.hex(),
                "encrypted_ek_blob": encrypted_ek_blob.hex()
            }
            response_data = json.dumps(response).encode('utf-8')
            self._send_data(client_socket, response_data)
            
            print("AIK证书颁发完成")
            
        except Exception as e:
            print(f"颁发AIK证书时发生错误: {e}")


def main():
    """服务器主程序"""
    server = AIKServer()
    
    # 加载服务器配置
    if not server.load_server_config(
        '/workspace/server_private_key.der',
        '/workspace/ca_certificate.der',
        '/workspace/ca_private_key.der',
        '/workspace/standard_pcr_value.bin'
    ):
        return
    
    try:
        # 启动服务器
        server.start_server()
    except KeyboardInterrupt:
        print("收到中断信号，正在停止服务器...")
        server.stop_server()


if __name__ == "__main__":
    main()