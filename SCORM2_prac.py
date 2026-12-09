
import zipfile
from pathlib import Path

# Path is a class from pathlib used to work with files and folders
folder = Path("broken_samples")

# Create the folder if it does not already exist
folder.mkdir(exist_ok=True)

# TEST 1: ZIP without a manifest
# 'w' means write mode, used to create a new ZIP file
with zipfile.ZipFile(folder / "missing_manifest.zip", "w") as archive:
    archive.writestr("index.html", "<html>Test course</html>")

# TEST 2: Corrupt or incomplete ZIP
# write_bytes() writes binary data directly to a file
(folder / "corrupt.zip").write_bytes(b"PK\x03\x04")

# TEST 3: Manifest referencing a missing start page
# Triple quotation marks allow strings to span multiple lines
manifest = """
<manifest>
    <metadata>
        <schema>ADL SCORM</schema>
        <schemaversion>1.2</schemaversion>
    </metadata>
    <organizations default="ORG1">
        <organization identifier="ORG1">
            <title>Broken Course</title>
            <item identifier="ITEM1" identifierref="RES1">
                <title>Lesson One</title>
            </item>
        </organization>
    </organizations>
    <resources>
        <resource identifier="RES1" type="webcontent"
                  href="missing.html"/>
    </resources>
</manifest>
"""

with zipfile.ZipFile(folder / "missing_start_page.zip", "w") as archive:
    archive.writestr("imsmanifest.xml", manifest)

# TEST 4: Normal text file with a ZIP extension
(folder / "fake.zip").write_text("This is not a ZIP file.")

# TEST 5: ZIP slip
# The suspicious path is stored inside the archive, never extracted
with zipfile.ZipFile(folder / "zip_slip.zip", "w") as archive:
    archive.writestr("../../file.txt", "Security test")
    archive.writestr("imsmanifest.xml", manifest)

# TEST 6: Safe simulation of a suspicious compression ratio
# Repeated characters compress very efficiently
# Only 2 MiB of uncompressed data, not a destructive ZIP bomb
with zipfile.ZipFile(
    folder / "zip_bomb_simulation.zip",
    "w",
    compression=zipfile.ZIP_DEFLATED
) as archive:
    archive.writestr("repeated.txt", "A" * (2 * 1024 * 1024))
    archive.writestr("imsmanifest.xml", manifest)

print("Six broken test samples created successfully.")
