import os
from dotenv import load_dotenv

load_dotenv()  # this reads .env and puts values into os.environ

JWT_SECRET = os.environ["JWT_SECRET"]