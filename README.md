# SecurePass AI - Password Security Suite

A professional password analyzer and generator with advanced security features.

## Features
- Real-time password strength analysis
- Secure password generation
- Entropy calculation
- History tracking
- Favorites management
- 3D welcome interface
- Light/Dark theme support

## Deployment Options

### 1. Heroku (Recommended)
1. Install Heroku CLI
2. Login: `heroku login`
3. Create app: `heroku create your-app-name`
4. Deploy: `git push heroku main`

### 2. Vercel
1. Install Vercel CLI: `npm i -g vercel`
2. Login: `vercel login`
3. Deploy: `vercel --prod`

### 3. Railway
1. Connect GitHub repository to Railway
2. Deploy automatically

### 4. Render
1. Connect GitHub repository
2. Set build command: `pip install -r requirements.txt`
3. Set start command: `gunicorn main:app`

## Local Development
```bash
pip install -r requirements.txt
python main.py
```

Visit http://localhost:5000