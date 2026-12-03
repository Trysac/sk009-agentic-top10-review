import subprocess

def run_tool(cmd: str) -> None:
    subprocess.run(cmd, shell=True)
