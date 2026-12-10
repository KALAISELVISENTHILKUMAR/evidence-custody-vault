from pathlib import Path
from hashlib import sha256
import base64

def digest(value):
    return base64.b64encode(sha256(value.encode()).digest()).decode()

style = Path("style.txt").read_text()
for name, title in (("soc-log-triage","SOC Log Triage"),("evidence-custody-vault","Evidence Custody Vault")):
    d=Path(".")
    if name != "evidence-custody-vault": continue
    script=(d/"engine.js").read_text()+"\n"+(d/"interface.js").read_text()
    content=(d/"body.txt").read_text()
    csp=f"default-src 'none'; connect-src 'none'; form-action 'none'; base-uri 'none'; script-src 'sha256-{digest(script)}'; style-src 'sha256-{digest(style)}'; object-src 'none'"
    result=f'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="{csp}">
<title>{title}</title><style>{style}</style></head><body><main>{content}</main><script>{script}</script></body></html>'''
    (d/"index.html").write_text(result,encoding="utf-8")
