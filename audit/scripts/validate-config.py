import pathlib,sys
root=pathlib.Path(sys.argv[1] if len(sys.argv)>1 else '.')
assert (root/'audit/config/audit-config.yml').exists()
print('config ok')
