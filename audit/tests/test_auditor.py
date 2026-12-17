import subprocess,sys,pathlib
subprocess.check_call([sys.executable,'-m','unittest','discover','-s','audit/tests','-p','test_*.py'])
