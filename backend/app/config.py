from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    ai_base_url: str = "https://aiproviders.s3corp.com.vn/v1"
    ai_api_key: str = ""
    ai_model_id: str = ""
    database_url: str = "sqlite:///./data/vulnloop.db"
    upload_dir: str = "./data/uploads"
    cors_origins: str = "http://localhost:3000,http://127.0.0.1:3000"
    nvd_api_key: str = ""
    max_turns: int = 5


settings = Settings()
