#!/usr/bin/env sh
# Regenerates the benign SIS SARIF smoke fixtures. All content is inert and safe to publish.
set -eu
cd "$(dirname "$0")/.."
mkdir -p fixtures

# 1) PDF with an OpenAction JavaScript (benign alert). Rich: 11 findings, severities 0.0/1.0/4.0/7.0,
#    including an error-level renderer-divergence. All results carry physical (region) locations.
cat > fixtures/openaction.pdf <<'PDF'
%PDF-1.4
1 0 obj
<< /Type /Catalog /Pages 2 0 R /OpenAction 4 0 R >>
endobj
2 0 obj
<< /Type /Pages /Kids [3 0 R] /Count 1 >>
endobj
3 0 obj
<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>
endobj
4 0 obj
<< /Type /Action /S /JavaScript /JS (app.alert\('SIS SARIF smoke test benign fixture'\);) >>
endobj
trailer
<< /Root 1 0 R >>
%%EOF
PDF

# 2) Synthetic, minimal OOXML .docx carrying ONE external relationship (a plain https hyperlink).
#    This is the nested-asset-graph case: SIS attaches the finding to an inner node, so the SARIF
#    result carries `logicalLocations` (fullyQualifiedName "ooxml:root"). Verify with --deep.
python3 - <<'PY'
import zipfile
ct = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
 '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
 '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
 '<Default Extension="xml" ContentType="application/xml"/>'
 '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
 '</Types>')
root_rels = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
 '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
 '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
 '</Relationships>')
doc = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
 '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" '
 'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
 '<w:body><w:p><w:hyperlink r:id="rId1000"><w:r><w:t>SIS SARIF smoke test - benign external link</w:t></w:r></w:hyperlink></w:p></w:body>'
 '</w:document>')
doc_rels = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
 '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
 '<Relationship Id="rId1000" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" '
 'Target="https://example.com/benign-smoke-target" TargetMode="External"/>'
 '</Relationships>')
def add(z, name, data):
    # Fixed timestamp + mode so regenerating the fixture is byte-for-byte deterministic.
    zi = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
    zi.compress_type = zipfile.ZIP_DEFLATED
    zi.external_attr = 0o644 << 16
    z.writestr(zi, data)

with zipfile.ZipFile("fixtures/external_link.docx","w",zipfile.ZIP_DEFLATED) as z:
    add(z, "[Content_Types].xml", ct)
    add(z, "_rels/.rels", root_rels)
    add(z, "word/document.xml", doc)
    add(z, "word/_rels/document.xml.rels", doc_rels)
PY

# 3) Tiny blob with a fake "MZ" PE header + benign strings. SIS emits `pe:parsed` at ARTIFACT level
#    (no byte region) — exercises the item-3 artifact-location fallback — plus a region-located
#    file_type_mismatch. No executable code.
printf 'MZ\220\000\003\000\000\000powershell -enc SQBFAFgA cmd.exe /c \000\000\000' > fixtures/sample.bin

# 4) HTML with an inline script (obfuscation-shaped but inert; the eval is intentionally not executed).
cat > fixtures/page.html <<'HTML'
<!doctype html><html><head><title>SIS smoke</title></head><body>
<p>Benign SIS SARIF smoke fixture.</p>
<script>
// benign but structurally interesting: a base64 string that is NEVER evaluated
var s = "YWxlcnQoJ1NJUyBzbW9rZSB0ZXN0Jyk=";
try { window.setTimeout(function(){ /* eval(atob(s)) intentionally NOT executed */ }, 0); } catch(e){}
document.write("<b>hello</b>");
</script>
</body></html>
HTML

# 5) Standalone JS, obfuscation-shaped but inert.
cat > fixtures/script.js <<'JS'
// Benign SIS SARIF smoke fixture: obfuscation-shaped but does nothing.
var _0x = ["\x68\x65\x6c\x6c\x6f"];
function decode(s){ return atob(s); }
var payload = "YWxlcnQoMSk=";
console.log(_0x[0], decode(payload).length);
JS

# 6) EICAR standard anti-malware TEST string (safe to publish by design).
printf 'X5O!P%%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > fixtures/eicar.txt

echo "fixtures regenerated."
