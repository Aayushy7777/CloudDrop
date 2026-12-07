# CloudDrop

Personal, zero-dependency file-sharing and File Drop server built in Go and Docker.

## Features
- **Admin Drive (`http://localhost:9200`)**: Log in (`admin` / `admin`), create client folders (e.g. `Client_Uploads`), upload, download, and manage files.
- **Public Links on Folders**: Click **Share** on any folder → **Create Public Link** with:
  - **Upload only (File Drop)**: Clients can drag & drop or click Upload straight into that folder without seeing other files.
  - **Upload & Edit**: Clients can upload, view, download, and delete files in that folder.
  - **View & Download**: Clients can view and download files in that folder.

## Run with Docker

```powershell
docker compose up -d --build
```
