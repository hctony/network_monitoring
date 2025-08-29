
import subprocess
import ipaddress
import time
import json
import os
import platform
import re
from concurrent.futures import ThreadPoolExecutor

# --- 설정 ---
SUBNETS_TO_SCAN = ["192.168.1.0/24", "110.15.136.0/24"]
SCAN_INTERVAL_SECONDS = 180  # 3분
BASELINE_FILE = "known_devices.json"
MAX_PING_WORKERS = 100

# --- 색상 코드 ---
C_RESET = "\033[0m"
C_RED = "\033[91m"
C_GREEN = "\033[92m"
C_YELLOW = "\033[93m"
C_BLUE = "\033[94m"
C_CYAN = "\033[96m"

def load_baseline():
    if os.path.exists(BASELINE_FILE):
        with open(BASELINE_FILE, 'r') as f:
            return json.load(f)
    return {}

def save_baseline(devices):
    with open(BASELINE_FILE, 'w') as f:
        json.dump(devices, f, indent=4, sort_keys=True)
    print(f"{C_GREEN}[INFO] 기준점 파일 '{BASELINE_FILE}'이(가) 저장되었습니다.{C_RESET}")

def ping_ip(ip):
    param = "-n" if platform.system().lower() == "windows" else "-c"
    command = ["ping", param, "1", "-W", "1", str(ip)]
    subprocess.run(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

def wake_up_network(subnet):
    print(f"{C_CYAN}[INFO] {subnet} 대역의 장치들을 깨우는 중...{C_RESET}")
    net = ipaddress.ip_network(subnet)
    with ThreadPoolExecutor(max_workers=MAX_PING_WORKERS) as executor:
        executor.map(ping_ip, net.hosts())
    print(f"{C_CYAN}[INFO] {subnet} 대역 Ping 스캔 완료.{C_RESET}")

def get_arp_table():
    arp_data = subprocess.run(["arp", "-a"], capture_output=True, text=True).stdout
    devices = {}
    # Linux/macOS: 192.168.1.1 at aa:bb:cc:dd:ee:ff [ether] on eth0
    # Windows: 192.168.1.1   aa-bb-cc-dd-ee-ff   dynamic
    for line in arp_data.splitlines():
        match = re.search(r"(\d+\.\d+\.\d+\.\d+).*?([0-9a-f]{2}[:-]){5}[0-9a-f]{2}", line, re.IGNORECASE)
        if match:
            ip, mac = match.group(1), match.group(2).lower().replace("-", ":")
            # 게이트웨이 IP가 아니면서 로컬 IP인 경우만 추가
            if not ip.endswith('.255'):
                devices[ip] = mac
    return devices

def analyze_and_report(baseline, current_devices):
    print("\n--- 네트워크 분석 결과 ---")
    baseline_ips = set(baseline.keys())
    current_ips = set(current_devices.keys())

    new_ips = current_ips - baseline_ips
    missing_ips = baseline_ips - current_ips

    has_changes = False

    if new_ips:
        has_changes = True
        print(f"\n{C_GREEN}[+] 새로운 장비 탐지됨:{C_RESET}")
        for ip in sorted(new_ips):
            print(f"  - IP: {ip}, MAC: {current_devices[ip]}")

    if missing_ips:
        has_changes = True
        print(f"\n{C_YELLOW}[-] 사라진 장비 탐지됨:{C_RESET}")
        for ip in sorted(missing_ips):
            print(f"  - IP: {ip}, MAC: {baseline[ip]}")

    for ip in baseline_ips.intersection(current_ips):
        if baseline[ip] != current_devices[ip]:
            has_changes = True
            print(f"\n{C_RED}[!] IP 충돌 또는 MAC 변경 감지됨!{C_RESET}")
            print(f"  - IP: {ip}")
            print(f"    (기존) MAC: {baseline[ip]}")
            print(f"    (현재) MAC: {current_devices[ip]}")

    if not has_changes:
        print(f"\n{C_BLUE}[OK] 변경 사항 없음. 네트워크가 안정적입니다.{C_RESET}")

    return new_ips or missing_ips or any(baseline.get(ip) != current_devices.get(ip) for ip in current_devices)

if __name__ == "__main__":
    is_first_run = not os.path.exists(BASELINE_FILE)
    if is_first_run:
        print(f"{C_YELLOW}[주의] 기준점 파일({BASELINE_FILE})이 없습니다. 첫 실행 시 현재 네트워크 상태를 기준으로 파일을 생성합니다.{C_RESET}")

    while True:
        print(f"\n{'='*50}\n{time.strftime('%Y-%m-%d %H:%M:%S')} - 네트워크 감시 시작\n{'='*50}")
        baseline = load_baseline()
        
        for subnet in SUBNETS_TO_SCAN:
            wake_up_network(subnet)
        
        time.sleep(5) # ARP 테이블이 채워질 시간
        current_devices = get_arp_table()

        if is_first_run:
            save_baseline(current_devices)
            is_first_run = False
        else:
            if analyze_and_report(baseline, current_devices):
                # 변경 사항이 있을 때만 사용자에게 업데이트 여부 질문
                choice = input(f"\n{C_YELLOW}[?] 변경 사항을 새로운 기준점으로 저장하시겠습니까? (yes/no): {C_RESET}").lower()
                if choice == 'yes':
                    save_baseline(current_devices)

        print(f"\n--- {SCAN_INTERVAL_SECONDS}초 후 다음 스캔을 시작합니다. ---")
        time.sleep(SCAN_INTERVAL_SECONDS)
