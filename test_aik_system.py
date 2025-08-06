#!/usr/bin/env python3
"""
AIK证书申请系统测试程序
"""

import time
import threading
import subprocess
import sys
import os
from generate_certificates import generate_test_certificates


def test_aik_system():
    """测试完整的AIK证书申请系统"""
    
    print("=" * 60)
    print("AIK证书申请系统测试程序")
    print("=" * 60)
    
    # 检查是否需要生成测试证书
    required_files = [
        '/workspace/ca_private_key.der',
        '/workspace/ca_certificate.der',
        '/workspace/server_private_key.der',
        '/workspace/ek_private_key.der',
        '/workspace/ek_certificate.der',
        '/workspace/platform_certificate.der',
        '/workspace/conformance_certificate.der',
        '/workspace/standard_pcr_value.bin'
    ]
    
    missing_files = [f for f in required_files if not os.path.exists(f)]
    
    if missing_files:
        print("检测到缺少测试证书文件，正在生成...")
        generate_test_certificates()
        print()
    else:
        print("测试证书文件已存在")
    
    # 测试步骤
    print("\n开始测试AIK证书申请流程:")
    print("1. 启动服务器")
    print("2. 等待服务器准备就绪")
    print("3. 启动客户端申请证书")
    print("4. 验证结果")
    print()
    
    # 启动服务器进程
    print("正在启动服务器...")
    server_process = subprocess.Popen(
        [sys.executable, '/workspace/server.py'],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True
    )
    
    # 等待服务器启动
    print("等待服务器启动 (3秒)...")
    time.sleep(3)
    
    # 检查服务器是否正常启动
    if server_process.poll() is not None:
        stdout, stderr = server_process.communicate()
        print(f"服务器启动失败!")
        print(f"标准输出: {stdout}")
        print(f"错误输出: {stderr}")
        return False
    
    print("服务器启动成功")
    
    try:
        # 启动客户端进程
        print("\n正在启动客户端...")
        client_process = subprocess.Popen(
            [sys.executable, '/workspace/client.py'],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True
        )
        
        # 等待客户端完成
        stdout, stderr = client_process.communicate(timeout=30)
        
        print("客户端执行完成")
        print(f"客户端输出:\n{stdout}")
        
        if stderr:
            print(f"客户端错误:\n{stderr}")
        
        # 检查是否生成了AIK证书
        if os.path.exists('/workspace/aik_certificate.der') and os.path.exists('/workspace/aik_private_key.der'):
            print("\n✅ 测试成功! AIK证书申请完成")
            print("生成的文件:")
            print("- aik_certificate.der (AIK证书)")
            print("- aik_private_key.der (AIK私钥)")
            
            # 显示文件大小
            cert_size = os.path.getsize('/workspace/aik_certificate.der')
            key_size = os.path.getsize('/workspace/aik_private_key.der')
            print(f"- AIK证书大小: {cert_size} 字节")
            print(f"- AIK私钥大小: {key_size} 字节")
            
            return True
        else:
            print("\n❌ 测试失败! 未找到生成的AIK证书文件")
            return False
            
    except subprocess.TimeoutExpired:
        print("\n❌ 测试超时! 客户端执行时间过长")
        client_process.kill()
        return False
        
    except Exception as e:
        print(f"\n❌ 测试过程中发生错误: {e}")
        return False
        
    finally:
        # 停止服务器
        print("\n正在停止服务器...")
        server_process.terminate()
        try:
            server_process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            server_process.kill()
        print("服务器已停止")


def run_server_only():
    """仅运行服务器（用于手动测试）"""
    print("启动AIK证书服务器...")
    
    # 检查证书文件
    required_files = [
        '/workspace/ca_private_key.der',
        '/workspace/ca_certificate.der',
        '/workspace/server_private_key.der',
        '/workspace/standard_pcr_value.bin'
    ]
    
    missing_files = [f for f in required_files if not os.path.exists(f)]
    
    if missing_files:
        print("缺少必要的证书文件，正在生成...")
        generate_test_certificates()
    
    # 运行服务器
    os.system(f"{sys.executable} /workspace/server.py")


def run_client_only():
    """仅运行客户端（用于手动测试）"""
    print("启动AIK证书申请客户端...")
    
    # 检查证书文件
    required_files = [
        '/workspace/ek_private_key.der',
        '/workspace/ek_certificate.der',
        '/workspace/platform_certificate.der',
        '/workspace/conformance_certificate.der'
    ]
    
    missing_files = [f for f in required_files if not os.path.exists(f)]
    
    if missing_files:
        print("缺少必要的证书文件，正在生成...")
        generate_test_certificates()
    
    # 运行客户端
    os.system(f"{sys.executable} /workspace/client.py")


def main():
    """主程序入口"""
    if len(sys.argv) > 1:
        mode = sys.argv[1].lower()
        if mode == "server":
            run_server_only()
        elif mode == "client":
            run_client_only()
        elif mode == "generate":
            generate_test_certificates()
        elif mode == "test":
            test_aik_system()
        else:
            print_usage()
    else:
        # 默认运行完整测试
        test_aik_system()


def print_usage():
    """打印使用说明"""
    print("AIK证书申请系统")
    print("用法:")
    print(f"  {sys.argv[0]}              # 运行完整测试")
    print(f"  {sys.argv[0]} test         # 运行完整测试")
    print(f"  {sys.argv[0]} server       # 仅启动服务器")
    print(f"  {sys.argv[0]} client       # 仅启动客户端")
    print(f"  {sys.argv[0]} generate     # 生成测试证书")


if __name__ == "__main__":
    main()