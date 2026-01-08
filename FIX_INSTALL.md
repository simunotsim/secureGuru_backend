# Fix for Installation Errors

## Problem: pydantic-core build error

If you're getting errors like:
```
ERROR: Failed building wheel for pydantic-core
```

## Solution

### Step 1: Update pip, setuptools, and wheel
```bash
pip install --upgrade pip setuptools wheel
```

### Step 2: Install Rust (if needed for maturin)
**On macOS:**
```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source $HOME/.cargo/env
```

**Or install via Homebrew:**
```bash
brew install rust
```

### Step 3: Try installing again
```bash
pip install -r requirements.txt
```

### Alternative: Use pre-built wheels
If the above doesn't work, try:
```bash
pip install --only-binary :all: -r requirements.txt
```

### Alternative 2: Install packages individually
```bash
pip install fastapi
pip install "uvicorn[standard]"
pip install python-dotenv
pip install openai
pip install pydantic
pip install python-multipart
```

### Alternative 3: Use Python 3.11+ (recommended)
pydantic-core builds better with Python 3.11+. Check your Python version:
```bash
python3 --version
```

If you need to upgrade Python:
```bash
# On macOS with Homebrew
brew install python@3.11
```

Then create a new virtual environment:
```bash
python3.11 -m venv venv
source venv/bin/activate
pip install --upgrade pip setuptools wheel
pip install -r requirements.txt
```

