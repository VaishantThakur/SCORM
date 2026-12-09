# SCORM Package Validator

## About the project

This project checks uploaded SCORM packages in ZIP format using Python. It supports SCORM 1.2 and SCORM 2004.

The script checks whether:

- The uploaded file is a valid ZIP file.
- The imsmanifest.xml file exists at the root of the ZIP.
- The SCORM version is supported.
- The course title and start page can be found.
- The start page exists inside the ZIP.
- The ZIP contains unsafe paths or signs of a possible ZIP bomb.

## Requirements

- Python 3
- defusedxml

To install defusedxml, run:

```bash
py -m pip install defusedxml
```

The other modules used in the script are part of Python's standard library.

## How to run

To test the public SCORM packages:

```bash
py SCORM_validator.py samples
```

To test both the public packages and the broken packages:

```bash
py SCORM_validator.py samples broken_samples
```

The samples and broken_samples folders should contain the respective ZIP files.

## Results

The script prints the results in the terminal and generates a results.csv file containing the package name, SCORM version, course title, start page, status and reason for failure, if applicable.

A total of 11 files were tested:

- 5 public SCORM packages
- 6 deliberately broken files

All five public packages passed, and all six broken files were rejected as expected.

The script checks the structure and certain security risks of a SCORM package. It does not check whether the entire course runs correctly inside an LMS.