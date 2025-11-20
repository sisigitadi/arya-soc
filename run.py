import streamlit.web.cli as stcli
import os, sys

def resolve_path(path):
    if getattr(sys, "frozen", False):
        basedir = sys._MEIPASS
    else:
        basedir = os.path.dirname(__file__)
    return os.path.join(basedir, path)

if __name__ == "__main__":
    # Tentukan target file aplikasi
    app_path = resolve_path("app.py")
    
    # Set environment variable agar tidak muncul warning
    os.environ["STREAMLIT_GLOBAL_DEVELOPMENT_MODE"] = "false"
    
    # Jalankan perintah CLI streamlit secara internal
    sys.argv = [
        "streamlit",
        "run",
        app_path,
        "--global.developmentMode=false",
        "--server.headless=true",  # Jangan buka terminal server
    ]
    sys.exit(stcli.main())