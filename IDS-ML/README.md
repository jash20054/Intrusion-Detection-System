# Machine Learning Intrusion Detection System (IDS)

## Overview
This project is a Machine Learning-based Intrusion Detection System (IDS)
designed for cybersecurity internship and portfolio projects.

## Features
- Packet capture using Scapy
- Machine learning attack detection
- Flask dashboard
- Real-time monitoring
- CSV dataset support

## Run Project

### Create Virtual Environment
python -m venv venv

### Activate Environment
Windows:
venv\Scripts\activate

Linux/Mac:
source venv/bin/activate

### Install Dependencies
pip install -r requirements.txt

### Train Model
cd model
python train_model.py

### Run Flask App
python app.py