import yaml
import os
from dataclasses import dataclass
from typing import List

@dataclass
class LoggingConfig:
    level: str
    file_path: str
    format: str

@dataclass
class ModelConfig:
    path: str
    scaler_path: str
    threshold: float
    feature_columns: List[str]

@dataclass
class NetworkConfig:
    interface: str
    capture_timeout: int
    window_size: int

@dataclass
class DatabaseConfig:
    path: str

@dataclass
class TrainingConfig:
    test_size: float
    random_state: int
    n_estimators: int
    max_depth: int
    min_samples_split: int

@dataclass
class Config:
    logging: LoggingConfig
    model: ModelConfig
    network: NetworkConfig
    database: DatabaseConfig
    training: TrainingConfig
    
    @classmethod
    def load(cls, config_path: str):
        with open(config_path, 'r') as f:
            config_dict = yaml.safe_load(f)
            
        return cls(
            logging=LoggingConfig(**config_dict['logging']),
            model=ModelConfig(**config_dict['model']),
            network=NetworkConfig(**config_dict['network']),
            database=DatabaseConfig(**config_dict['database']),
            training=TrainingConfig(**config_dict['training'])
        )