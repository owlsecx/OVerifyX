

#!/usr/bin/env python3
# ╔══════════════════════════════════════════════════════════════════════════╗
#  Tool      : OVerifyX  —  Professional File Integrity Suite
#  Category  : OForensics / File Analysis
#  Purpose   : Cryptographic hash calculation & verification,
#              multi-algorithm, batch mode, deep file analysis,
#              tamper detection, digital signatures, entropy analysis,
#              hex viewer, file comparison, scheduled monitoring
#  Developer : khaled.s.haddad
#  Website   : owlsec.org
#  Version   : v1.0
#  Year      : 2026
# ╚══════════════════════════════════════════════════════════════════════════╝

import argparse
import tkinter as tk
from tkinter import ttk, scrolledtext, filedialog, messagebox, font as tkfont
import hashlib
import os
import sys
import json
import csv
import time
import math
import struct
import zlib
import threading
import queue
import subprocess
import platform
import mimetypes
import binascii
import re
import stat
import shutil
from datetime import datetime
from pathlib import Path
from typing import Optional, Dict, List, Tuple, Any
