import json,pathlib,sys
root=pathlib.Path(sys.argv[1] if len(sys.argv)>1 else '.')
print(json.dumps({"bomFormat":"CycloneDX","specVersion":"1.5","components":[]}))
