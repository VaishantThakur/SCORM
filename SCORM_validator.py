import zipfile
from defusedxml import ElementTree as ET
# Import specific exception classes so malformed or unsafe XML can be handled.
from defusedxml.common import DefusedXmlException
from pathlib import Path
from urllib.parse import urlsplit, unquote, urljoin
import csv
import argparse
import re
import stat
import zlib

# These are proposed application limits, not requirements of the SCORM standard.
MAX_TOTAL_SIZE = 5 * 1024 ** 3
MAX_RATIO = 1000
MAX_ENTRIES = 100000


def unsafe_path(name):
    # replace() returns a new string; split() divides a string into a list.
    # Treat backslashes as separators too, since Windows uses them in paths.
    name = name.replace('\\', '/')
    return (name.startswith('/') or '..' in name.split('/')
            or ':' in name or '\x00' in name)


def validate_scorm(path):
    # A dictionary stores key-value pairs, e.g. {'name': 'Golf'}.
    result = {'package': Path(path).name, 'version': '', 'title': '',
              'start_page': '', 'status': 'FAIL', 'reason': ''}

    def fail(reason):
        # A nested function can access the dictionary defined in its outer function.
        result['reason'] = reason
        print(f'FAIL: {reason}')
        return result

    try:
        # if not module.fucntion(argument) like math.sqrt(25)
        # or use if zipfile.is_zipfile(path) == False:
        if not zipfile.is_zipfile(path):
            return fail('invalid ZIP file')

        # Rejecting files that aren't recognised as ZIP archives
        # just 'cause its a valid zip file it is not a valid scorm package

        #  open in read mode
        with zipfile.ZipFile(path, 'r') as archive:
            names = archive.namelist()

            # infolist() returns ZipInfo objects for every entry, not just names.
            entries = archive.infolist()
            if len(entries) > MAX_ENTRIES:
                return fail('Too many ZIP entries')
            # set() removes duplicates, so unequal lengths indicate repeated names.
            if len(set(names)) != len(names):
                return fail('Duplicate ZIP entry names')
            total = 0
            for entry in entries:
                # orig_filename retains the original name before ZIP name processing.
                if unsafe_path(entry.orig_filename):
                    return fail(f'Unsafe ZIP path: {entry.orig_filename}')
                # >> shifts bits right; external_attr stores Unix mode in its upper bits.
                if stat.S_ISLNK(entry.external_attr >> 16):
                    return fail('Symbolic link inside ZIP')
                total += entry.file_size
                if total > MAX_TOTAL_SIZE:
                    return fail('Possible ZIP bomb: total uncompressed size exceeds limit')
                # max() avoids division by zero for entries with zero compressed bytes.
                if entry.file_size / max(1, entry.compress_size) > MAX_RATIO:
                    return fail('Possible ZIP bomb: excessive compression ratio')
                # & is bitwise AND; bit 0 of flag_bits indicates encryption.
                if entry.flag_bits & 1:
                    return fail('Encrypted ZIP entry')

            #  check for the manifest at the root
            # A manifest is a document that describes the contents and structure of a package.
            # ims = instructional management systems, org behing the original content apckaging standard
            #  .xml = extnesible markup lanuguage, the file format used to sotre structured information
            if "imsmanifest.xml" not in names:
                return fail('Manifest missing from root')

            print("Manifest found")

            # Retrieve metadata about the manifest file
            # getinfo() returns information about a file inside the ZIP
            info = archive.getinfo("imsmanifest.xml")

            # Set a maximum manifest size of 2 MiB
            # Prevent excessively large XML files from being loaded
            limit = 2 * 1024 * 1024

            if info.file_size > limit:
                return fail('Manifest too large')

            # Read the manifest without extracting the ZIP
            # raw stores the contents of the XML file as bytes
            with archive.open(info) as stream:
                raw = stream.read(limit + 1)

            # Additional check to ensure the size limit is not exceeded
            if len(raw) > limit:
                return fail('Manifest too large')

            # Parse the XML into a tree of elements (reading raw XML text or a file and converting it into a hierarchical data structure of elements (nodes) that a program can inspect, navigate, and modify.)
            # Reject document type declarations for security
            # forbid_dtd is a predefined parameter of defusedxml's fromstring()
            # DTD = Document Type Definition
            # Setting it to True rejects XML documents containing DTD declarations
            root = ET.fromstring(raw, forbid_dtd=True)
            # rsplit() splits from the right; [-1] retrieves the last list element.
            if root.tag.rsplit('}', 1)[-1] != 'manifest':
                return fail('XML root is not a manifest')

            # Locate the SCORM version inside the manifest
            version_element = root.find("{*}metadata/{*}schemaversion")

            # Check whether the version element exists
            if version_element is None:
                return fail('SCORM version not found')

            # Retrieve the text stored inside the version element
            version = version_element.text
            print(f"SCORM version: {version}")
            # or supplies an empty string if text is None; strip() removes outer whitespace.
            version = (version or '').strip()
            schema = (root.findtext('{*}metadata/{*}schema') or '').strip()
            if schema.upper() != 'ADL SCORM':
                return fail('Unsupported or missing SCORM schema')
            if version == '1.2':
                result['version'] = '1.2'
            # re.fullmatch() checks whether the entire string matches a regular expression.
            # r before a string preserves backslashes; ? means an optional preceding group.
            elif re.fullmatch(r'2004(?:\s+(?:[234](?:nd|rd|th)\s+Edition))?', version, re.I) or version == 'CAM 1.3':
                result['version'] = '2004'
            else:
                return fail(f'Unsupported SCORM version: {version}')

            # {*} matches any XML namespace; find() returns an Element or None.
            organizations = root.find('{*}organizations')
            if organizations is None:
                return fail('Organizations missing')
            # get() retrieves an XML attribute, unlike .text which retrieves element text.
            default_id = organizations.get('default')
            choices = organizations.findall('{*}organization')
            organization = None
            for choice in choices:
                if choice.get('identifier') == default_id:
                    organization = choice
                    break
            if organization is None:
                if default_id or not choices:
                    return fail('Default organization not found')
                organization = choices[0]
            # findtext() combines finding an element with retrieving its text.
            result['title'] = (organization.findtext('{*}title') or '').strip()
            if not result['title']:
                return fail('Course title missing')

            resources = root.find('{*}resources')
            if resources is None:
                return fail('Resources missing')
            # Dictionary comprehension: map each resource identifier to its XML element.
            resource_map = {r.get('identifier'): r for r in resources.findall('{*}resource')}
            resource = None
            # .// searches descendants at any depth, including nested course items.
            # Choose the first item referencing a launchable resource in document order.
            for item in organization.findall('.//{*}item'):
                ref = item.get('identifierref')
                if not ref:
                    continue
                candidate = resource_map.get(ref)
                if candidate is None:
                    return fail(f'Unknown resource reference: {ref}')
                if candidate.get('href'):
                    resource = candidate
                    break
            if resource is None:
                return fail('No launchable resource found')

            # xml:base can specify a directory relative to the containing XML element.
            # urljoin() combines relative URL paths, like joining a folder and filename.
            base_key = '{http://www.w3.org/XML/1998/namespace}base'
            launch = ''
            for part in (root.get(base_key, ''), resources.get(base_key, ''),
                         resource.get(base_key, ''), resource.get('href')):
                # urlsplit() separates a URL into scheme, host, path, query and fragment.
                parsed = urlsplit(part)
                if parsed.scheme or parsed.netloc or unsafe_path(unquote(parsed.path)):
                    return fail('Unsafe or external launch path')
                launch = urljoin(launch, part)
            # unquote() decodes URL escapes, e.g. %20 becomes a space.
            # Ignore query strings and fragments when checking the actual file name.
            start_page = unquote(urlsplit(launch).path)
            result['start_page'] = start_page
            if not start_page or unsafe_path(start_page):
                return fail('Invalid launch path')
            if start_page not in names or archive.getinfo(start_page).is_dir():
                return fail('Start page missing from ZIP')

            result['status'] = 'PASS'
            print(f"PASS: {result['title']} | {start_page}")
            return result

    # Handle corrupt or incomplete ZIP files
    except zipfile.BadZipFile:
        return fail('Corrupt/incomplete ZIP file')

    # Handle operating system and file access errors
    except OSError as error:
        return fail(f'Unable to access file: {error}')
    # A tuple of exception classes lets one handler catch several error types.
    except (ET.ParseError, DefusedXmlException) as error:
        return fail(f'Invalid or unsafe XML: {error}')
    except (RuntimeError, NotImplementedError, ValueError, EOFError, zlib.error) as error:
        return fail(f'Unable to process package: {error}')


def main():
    # argparse reads arguments supplied in the terminal after the script name.
    parser = argparse.ArgumentParser(description='Inspect SCORM ZIP packages')
    parser.add_argument('paths', nargs='+', help='ZIP files or folders of ZIP files')
    parser.add_argument('--output', default='results.csv', help='Results CSV filename')
    args = parser.parse_args()
    paths = []
    for value in args.paths:
        # Path is a class from pathlib that represents a filesystem location.
        path = Path(value)
        if path.is_dir():
            # iterdir() lists direct children; suffix returns the file extension.
            paths.extend(sorted(p for p in path.iterdir() if p.is_file() and p.suffix.lower() == '.zip'))
        else:
            paths.append(path)
    if not paths:
        parser.error('No sample files found')
    results = []
    for path in paths:
        print(f'\nChecking {path}')
        results.append(validate_scorm(path))
    # newline='' prevents extra blank CSV rows on Windows.
    with open(args.output, 'w', newline='', encoding='utf-8') as output:
        writer = csv.DictWriter(output, fieldnames=['package', 'version', 'title', 'start_page', 'status', 'reason'])
        writer.writeheader()
        writer.writerows(results)
    print(f'\nResults saved to {args.output}')


# __name__ is a predefined variable; this condition runs main only when executed directly.
if __name__ == '__main__':
    main()
