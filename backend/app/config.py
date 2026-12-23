from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    ai_base_url: str = "http://152.53.208.182:20128/v1"
    ai_api_key: str = ""
    ai_model_id: str = ""
    database_url: str = "sqlite:///./data/vulnloop.db"
    upload_dir: str = "./data/uploads"
    cors_origins: str = "http://localhost:3000,http://127.0.0.1:3000"
    nvd_api_key: str = ""
    max_turns: int = 5
    app_secret_key: str = ""  # any string; Fernet key is derived from it (SHA-256)
    enable_local_docker_exec: bool = False  # also requires the docker.sock mount in docker-compose.yml
    # Live mode (OFF by default): after the triage the AI REALLY runs commands on the target (exploits, escalation,
    # enumeration). Uncensored AI model only: a censored model refuses to write real payloads. No rollback.
    enable_live_exec: bool = False
    live_ai_model_id: str = ""  # optional separate model for live mode; empty = AI_MODEL_ID
    live_max_rounds: int = 10  # executed commands before the live report is forced
    live_cmd_timeout: int = 90  # seconds per live command


settings = Settings()
