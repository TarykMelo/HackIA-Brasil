import subprocess
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent


def main() -> None:
    p1 = subprocess.Popen([sys.executable, str(BASE_DIR / "server_vuln_8001.py")], cwd=BASE_DIR)
    p2 = subprocess.Popen([sys.executable, str(BASE_DIR / "server_seguro_8002.py")], cwd=BASE_DIR)

    print("Alvo 1 (Vulnerável) ativo em: http://127.0.0.1:8001")
    print("Alvo 2 (Seguro) ativo em:     http://127.0.0.1:8002")
    print("Pressione Ctrl + C para encerrar ambos.")

    try:
        p1.wait()
        p2.wait()
    except KeyboardInterrupt:
        p1.terminate()
        p2.terminate()


if __name__ == "__main__":
    main()