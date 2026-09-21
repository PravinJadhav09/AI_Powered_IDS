# AI-Powered Intrusion Detection System (AI IDS)

An AI-powered network intrusion detection system that combines machine learning and rule-based detection to monitor network traffic and identify suspicious activities.

## Requirements

### Backend Dependencies

The backend uses the following Python libraries:

```text
Flask
psutil
scikit-learn
PyYAML
gunicorn
```

Install all dependencies using:

```powershell
pip install -r requirements.txt
```

### Additional Requirements

* Python 3.x
* Node.js and npm
* A modern web browser
* Windows operating system (recommended for the current setup)

---

## Installation and Setup

### Step 1: Extract the Project

Extract all files from the provided ZIP file.

**Tip:** It is recommended to keep the project in the `D:\` drive.

Example:

```text
D:\ai-ids
```

### Step 2: Install Python

If Python is not installed on your computer, download and install it from:

https://www.python.org/downloads/

Verify the installation:

```powershell
python --version
```

### Step 3: Open the Backend Folder

Open PowerShell and navigate to the backend directory:

```powershell
cd D:\ai-ids\backend
```

**Note:** Your project path may be different. Replace `D:\ai-ids\backend` with your actual backend path.

### Step 4: Create a Python Virtual Environment

Create a virtual environment inside the backend folder:

```powershell
python -m venv venv
```

### Step 5: Activate the Virtual Environment

Activate the virtual environment using:

```powershell
.\venv\Scripts\Activate.ps1
```

After successful activation, your terminal should display `(venv)` at the beginning of the command line.

Example:

```text
(venv) PS D:\ai-ids\backend>
```

**Note:** Do not copy the example path if your project is stored in a different location. First navigate to your backend folder, then run the activation command.

### Step 6: Install Backend Dependencies

Make sure the virtual environment is activated, then install the required Python libraries:

```powershell
pip install -r requirements.txt
```

If `requirements.txt` is located in the project root instead of the backend folder, navigate to its location or provide the correct file path.

### Step 7: Start the Backend Server

Make sure you are inside the backend directory:

```powershell
cd D:\ai-ids\backend
```

Start the Flask backend:

```powershell
python app.py
```

The backend server should start at:

```text
http://127.0.0.1:5000
```

Keep this terminal running.

---

## Frontend Setup

### Step 8: Open Another Terminal

Open a new PowerShell window. Keep the backend terminal running.

### Step 9: Navigate to the Frontend Folder

```powershell
cd D:\ai-ids\frontend
```

**Note:** Replace the path if your project is stored in a different location.

### Step 10: Install Frontend Dependencies

If this is the first time running the frontend, install the required npm packages:

```powershell
npm install
```

### Step 11: Start the React Frontend

Run:

```powershell
npm start
```

The React frontend should open on:

```text
http://localhost:3000
```

---

## Access the Application

Open your browser and visit:

```text
http://localhost:3000
```

You can now access the AI IDS dashboard and monitor network traffic.

## Project Structure

```text
ai-ids/
│
├── backend/
│   ├── models/
│   ├── routes/
│   ├── services/
│   ├── utils/
│   ├── dataset/
│   ├── app.py
│   ├── requirements.txt
│   ├── ids_model.pkl
│   └── scaler.pkl
│
└── frontend/
    ├── public/
    ├── src/
    ├── package.json
    └── package-lock.json
```

## Important Notes

* Activate the Python virtual environment before running the backend.
* Run the backend and frontend in separate terminal windows.
* Keep the backend server running while using the frontend dashboard.
* Do not upload your `venv` or `node_modules` folders to GitHub.
* Do not upload passwords, API keys, or sensitive network capture files.
