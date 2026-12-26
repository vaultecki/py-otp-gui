# Third-party notices

VaultOTP itself is licensed under the [Apache License 2.0](LICENSE). It uses the software below,
which belongs to its respective authors and stays under its own license.

## Python packages

Installed by `pip install .` and contained in both downloads:

| Package | Used for | License |
|---|---|---|
| [Pillow](https://github.com/python-pillow/Pillow) | Images | MIT-CMU |
| [PyNaCl](https://github.com/pyca/pynacl) | Encryption | Apache-2.0 |
| ↳ [libsodium](https://github.com/jedisct1/libsodium) | Part of PyNaCl | ISC |
| ↳ [cffi](https://github.com/python-cffi/cffi) | Needed by PyNaCl | MIT-0 (older versions: MIT) |
| ↳ [pycparser](https://github.com/eliben/pycparser) | Needed by cffi | BSD-3-Clause |
| [NumPy](https://github.com/numpy/numpy) | Needed by OpenCV | BSD-3-Clause; parts under 0BSD, MIT, Zlib and CC0-1.0 |
| ↳ [OpenBLAS](https://github.com/OpenMathLib/OpenBLAS) | Part of NumPy | BSD-3-Clause |
| ↳ GCC runtime libraries | Part of NumPy | GPL-3.0-or-later with GCC Runtime Library Exception |
| [opencv-python-headless](https://github.com/opencv/opencv-python) | Reading QR codes | MIT (packaging), Apache-2.0 (OpenCV) |
| ↳ [FFmpeg](https://ffmpeg.org) | Part of opencv-python-headless | LGPL-2.1-or-later |
| [PyOTP](https://github.com/pyauth/pyotp) | Generating codes | MIT |
| [qrcode](https://github.com/lincolnloop/python-qrcode) | Creating QR codes | BSD-3-Clause |
| ↳ [colorama](https://github.com/tartley/colorama) | Needed by qrcode on Windows | BSD-3-Clause |

Pillow, NumPy and OpenCV contain further libraries. Their licenses are part of the license files
of these packages.

## Additionally in the Windows download

| Software | License |
|---|---|
| [Python](https://www.python.org) | PSF-2.0; the file also covers OpenSSL and the other bundled libraries |
| [Tcl/Tk](https://www.tcl-lang.org) | TCL |
| [PyInstaller](https://pyinstaller.org) (start program) | GPL-2.0-or-later with an exception that allows distributing the result under any license |

FFmpeg is removed from this download, because the app doesn't need it.

## Additionally in the Flatpak

| Software | License |
|---|---|
| [Tcl/Tk](https://www.tcl-lang.org) | TCL |
| [tkinter-standalone](https://github.com/iwalton3/tkinter-standalone) (Python's tkinter) | PSF-2.0 |

Python and other basic libraries come from the Freedesktop runtime, which is installed separately.

FFmpeg is included as separate, unmodified shared libraries, as published in opencv-python-headless.
Its source code and the build scripts are available from the
[FFmpeg](https://ffmpeg.org/download.html) and [opencv-python](https://github.com/opencv/opencv-python)
projects.

## Where to find the license texts

- **Windows:** in `VaultOTP-<version>-windows-licenses.txt` next to the `.exe` on the release page. The build collects it from the versions that are actually included, and fails if a text is missing.
- **Flatpak:** inside the package, in `/app/lib/python3.*/site-packages/*.dist-info/` and `/app/share/licenses/`.
- **pip:** in the `*.dist-info` folders of the installed packages.
