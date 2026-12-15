"""
Test the model training pipeline
"""

import pytest
import pandas as pd
import numpy as np
from pathlib import Path
import sys
import os
import tempfile
import yaml

# Add src directory to Python path
sys.path.append(str(Path(__file__).parent.parent / 'src'))

from train_model import ModelTrainer

@pytest.fixture
def sample_config():
    """Create a sample configuration for testing"""
    config = {
        'model': {
            'parameters': {
                'max_depth': 3,
                'learning_rate': 0.1,
                'n_estimators': 10,
                'objective': 'binary:logistic',
                'eval_metric': 'auc',
                'subsample': 0.8,
                'colsample_bytree': 0.8,
                'random_state': 42
            }
        }
    }
    
    # Create temporary config file
    with tempfile.NamedTemporaryFile(mode='w', suffix='.yaml', delete=False) as f:
        yaml.dump(config, f)
        config_path = f.name
    
    yield config_path
    os.unlink(config_path)

@pytest.fixture
def sample_data():
    """Create sample network traffic data for testing"""
    data = pd.DataFrame({
        'src_port': np.random.randint(1000, 65535, 100),
        'dst_port': np.random.randint(1000, 65535, 100),
        'protocol': np.random.choice(['TCP', 'UDP', 'ICMP'], 100),
        'packet_count': np.random.randint(1, 1000, 100),
        'byte_count': np.random.randint(100, 10000, 100),
        'duration': np.random.uniform(0, 100, 100),
        'is_threat': np.random.choice([0, 1], 100, p=[0.8, 0.2])
    })
    
    # Save to temporary CSV file
    with tempfile.NamedTemporaryFile(mode='w', suffix='.csv', delete=False) as f:
        data.to_csv(f.name, index=False)
        data_path = f.name
    
    yield data_path
    os.unlink(data_path)

def test_model_initialization(sample_config):
    """Test ModelTrainer initialization"""
    trainer = ModelTrainer(config_path=sample_config)
    assert trainer.model_params is not None
    assert trainer.label_column == 'is_threat'

def test_data_preparation(sample_config, sample_data):
    """Test data preparation"""
    trainer = ModelTrainer(config_path=sample_config)
    X_train, X_test, y_train, y_test = trainer.prepare_data(sample_data)
    
    # Check shapes
    assert len(X_train) > len(X_test)
    assert len(X_train) == len(y_train)
    assert len(X_test) == len(y_test)
    
    # Check feature scaling
    assert X_train.mean().mean() < 1.0
    assert X_train.std().mean() > 0.0
    
    # Check feature columns were saved
    assert os.path.exists('models/feature_columns.json')
    assert os.path.exists('models/scaler.joblib')

def test_model_training(sample_config, sample_data):
    """Test model training"""
    trainer = ModelTrainer(config_path=sample_config)
    X_train, X_test, y_train, y_test = trainer.prepare_data(sample_data)
    
    # Train model
    model = trainer.train_model(X_train, y_train)
    assert model is not None
    
    # Make predictions
    y_pred = model.predict(X_test)
    assert len(y_pred) == len(y_test)
    assert all(isinstance(pred, (np.int64, int)) for pred in y_pred)

def test_model_evaluation(sample_config, sample_data):
    """Test model evaluation"""
    trainer = ModelTrainer(config_path=sample_config)
    X_train, X_test, y_train, y_test = trainer.prepare_data(sample_data)
    model = trainer.train_model(X_train, y_train)
    
    # Evaluate model
    metrics = trainer.evaluate_model(model, X_test, y_test)
    
    # Check metrics
    assert 'classification_report' in metrics
    assert 'confusion_matrix' in metrics
    assert 'roc_auc' in metrics
    assert isinstance(metrics['roc_auc'], float)
    assert 0 <= metrics['roc_auc'] <= 1

def test_model_saving(sample_config, sample_data):
    """Test model and metrics saving"""
    trainer = ModelTrainer(config_path=sample_config)
    X_train, X_test, y_train, y_test = trainer.prepare_data(sample_data)
    model = trainer.train_model(X_train, y_train)
    metrics = trainer.evaluate_model(model, X_test, y_test)
    
    # Save model and metrics
    trainer.save_model(model, metrics)
    
    # Check if files were created
    assert os.path.exists('models/threat_detection_model.json')
    assert any(f.startswith('metrics_') and f.endswith('.json') for f in os.listdir('models'))

def test_complete_pipeline(sample_config, sample_data):
    """Test the complete training pipeline"""
    trainer = ModelTrainer(config_path=sample_config)
    
    # Run complete pipeline
    trainer.run_training(sample_data)
    
    # Check if all necessary files were created
    assert os.path.exists('models/threat_detection_model.json')
    assert os.path.exists('models/scaler.joblib')
    assert os.path.exists('models/feature_columns.json')
    assert any(f.startswith('metrics_') and f.endswith('.json') for f in os.listdir('models'))
