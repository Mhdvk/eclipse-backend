🛡️ Eclipse IDS — Backend API
Backend service for the Eclipse Intrusion Detection System (IDS). This service is built with FastAPI and connects to a cloud PostgreSQL (Neon.tech) database to serve network-traffic statistics, intrusion-detection logs, and machine-learning-based CSV file analysis.

🌐 Production (Live)
The backend is already deployed and can be used directly without running a local server:
Base URL: https://eclipse-backend-production.up.railway.app
Swagger UI (Interactive Documentation): https://eclipse-backend-production.up.railway.app/docs
OpenAPI Schema (for Hoppscotch/Postman Import): https://eclipse-backend-production.up.railway.app/openapi.json
Health Check: https://eclipse-backend-production.up.railway.app/health
The frontend team only needs the Base URL above. There is no need to clone this repository, run the backend locally, or access the database.

🛠️ Tech Stack
Framework: Python 3.11+ & FastAPI
Server: Uvicorn
Database: PostgreSQL (Hosted on Neon.tech)
Data Processing: Pandas, NumPy, Psycopg2

📁 Repository Structure
eclipse-backend/
├── .env                  # Local database credentials (not pushed to Git)
├── .gitignore            # Files/folders ignored by Git
├── ingest_data.py        # Migration and initial prediction script for simulation data to Neon
├── main.py               # Main FastAPI REST API code
├── README.MD             # Project documentation and team setup guide
└── requirements.txt      # Python dependency list

💻 Running Locally (Optional, for Backend Development)
This section is only for backend development. To use the API, use the Production URL above.
1. Clone the Repository
git clone https://github.com/Mhdvk/eclipse-backend.git
cd eclipse-backend
2. Install Dependencies
(Using a venv virtual environment first is recommended)
pip install -r requirements.txt
3. Configure the Environment Variable (.env)
Create a .env file in the eclipse-backend/ folder and fill it with your own Neon connection string from the Neon dashboard:
DATABASE_URL=postgresql://<user>:<password>@<host>/<database>?sslmode=require
Notes:
Never commit the .env file or share a database connection string with anyone.
If the Neon connection string contains &channel_binding=require, remove that part and keep only ?sslmode=require — psycopg2 rejects that channel_binding value.
4. Run the FastAPI Server
uvicorn main:app --reload --port 8000
After the server is running, the local API can be accessed through http://127.0.0.1:8000, with documentation at http://127.0.0.1:8000/docs.

📡 API Endpoints
Method
Endpoint
Description
Query / Body Parameters
GET
/health
Service health check
—
GET
/api/dashboard/summary
Retrieves the main KPI metric summary (total traffic, total attacks, benign traffic, attack percentage, number of affected assets, and unique attackers)
time_range (optional: 1h, 24h, 7d)
GET
/api/dashboard/traffic-hourly
Retrieves hourly network-traffic aggregation data for chart visualization
time_range (optional: 1h, 24h, 7d)
GET
/api/dashboard/top-ips
Retrieves the top attacker IPs and the most frequently targeted asset IPs
limit (optional, default: 5), time_range (optional)
GET
/api/dashboard/logs
Retrieves detailed network-traffic logs with filtering and pagination support
label (Malicious / Benign), search_ip, page (default: 1), limit (default: 20), time_range (optional)
GET
/api/dashboard/model-metrics
Retrieves model evaluation metrics along with live prediction counts
—
POST
/api/analyze-csv
Uploads a new .csv file to be predicted by the ML model and stored directly in the database
FormData with the file key (.csv)

🧪 Testing with Hoppscotch
Open Hoppscotch → Collections tab → click Import → choose Import from OpenAPI.
Enter the URL https://eclipse-backend-production.up.railway.app/openapi.json.
Set the global baseUrl variable to https://eclipse-backend-production.up.railway.app and click Send on each endpoint to view the JSON response structure.
