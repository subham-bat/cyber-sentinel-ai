from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "Cyber Sentinel AI"
    environment: str = "development"
    database_url: str = "sqlite:///./cyber_sentinel.db"
    jwt_secret: str = "change-this-secret-before-production"
    jwt_algorithm: str = "HS256"
    admin_username: str = "admin"
    admin_password: str = "change-me"
    cors_origins: str = "http://localhost:5173"
    demo_seed: bool = False
    device_online_seconds: int = 120
    anomaly_min_samples: int = 200      # ordinary samples needed before a device's model goes live
    anomaly_retrain_every: int = 100    # retrain after this many new ordinary samples
    anomaly_train_days: int = 7         # only the most recent week of behaviour is learned from
    anomaly_retention_days: int = 14    # samples older than this are deleted
    anomaly_max_train: int = 5000
    netwatch_learn_minutes: int = 60    # how long a network learns which paths and services are normal

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    @property
    def cors_origin_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]


settings = Settings()
