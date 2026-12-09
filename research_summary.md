# SCORM Package Processing – Research Summary

## 1. XML parsing

I looked at three Python libraries for reading and parsing the imsmanifest.xml file.

| Library | Advantages | Limitations |
|---|---|---|
| xml.etree.ElementTree | Built into Python, simple to use | Requires consideration of XML security risks when handling untrusted files |
| lxml | Fast and provides more advanced XML processing features | External library and requires careful parser configuration |
| defusedxml | Easy to use and designed to protect against common XML attacks | Requires separate installation |

I would recommend defusedxml since the SCORM packages are uploaded by users and cannot always be trusted.

In the script, I used forbid_dtd=True to reject XML documents containing DTD declarations. This helps reduce the risks associated with malicious XML content, such as entity expansion.

## 2. File type detection

| Library | Description |
|---|---|
| filetype | Detects file types by checking the binary signatures of files. It is easy to install and use. |
| python-magic | Uses libmagic to identify file types based on their contents. It may require additional system dependencies. |
| zipfile | Python's built-in module for working with ZIP files. |

For this particular task, I would recommend using zipfile.is_zipfile() as an initial check since we are specifically dealing with ZIP files.

Checking the file extension alone is not enough, since a normal text file can be renamed to .zip. Further checks are still needed because being recognised as a ZIP does not guarantee that the entire archive is valid.

## 3. Safe handling of ZIP files

Python's zipfile module allows us to open ZIP files, list their contents, retrieve file information and read individual files without extracting the entire archive.

However, additional security checks are needed.

- **ZIP slip:** A ZIP file may contain unsafe paths such as ../../file.txt. These could allow files to be written outside the intended folder during extraction. The script checks for unsafe paths and rejects such packages.

- **ZIP bomb:** A small compressed file may expand to a very large size. The script checks the declared uncompressed sizes and compression ratios before reading the manifest.

- **Large XML files:** Reading very large XML files can consume excessive memory. The script uses a 2 MiB limit for the manifest.

- **Invalid files:** Exception handling is used to prevent certain corrupt files and invalid XML documents from crashing the program.

The security limits used in the script are proposed limits and may need to be adjusted based on the actual requirements of the application.

## 4. Testing and observations

I tested five public SCORM packages downloaded from the SCORM Golf Examples website, covering SCORM 1.2 and SCORM 2004.

I also created six broken files to test the following cases:

- Missing manifest
- Corrupt ZIP
- Missing start page
- Normal file renamed to ZIP
- ZIP slip
- ZIP bomb simulation

All five public packages passed, and all six broken files were rejected for the expected reasons.

The ZIP bomb test was a controlled simulation using a small amount of highly compressible data.

## Conclusion

For the current requirements, I would recommend using zipfile along with defusedxml. Both are relatively simple to work with and provide the functionality needed to read SCORM packages without extracting them.

Additional security checks are still necessary, especially when handling files uploaded by users. The current script checks package structure and basic security risks but does not perform complete SCORM validation.

## References

- https://scorm.com/scorm-explained/
- https://scorm.com/scorm-explained/technical-scorm/golf-examples/
- https://docs.python.org/3/library/zipfile.html
- https://docs.python.org/3/library/xml.etree.elementtree.html
- https://pypi.org/project/defusedxml/
- https://lxml.de/
- https://pypi.org/project/filetype/
- https://pypi.org/project/python-magic/