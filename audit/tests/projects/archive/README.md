# archive fixture
No archive binary is committed. tests build these cases dynamically from
manifest.json (traversal, absolute path, symlink, executable member,
exec-bit member, clean zip) and assert safe_extract rejects the bad ones
wholesale and extracts nothing.
