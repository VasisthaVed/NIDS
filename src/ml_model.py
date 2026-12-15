# Standard library imports
import logging
import os
from typing import Dict, List, Any, Tuple
import random
import glob
import yaml
import numpy as np
import pandas as pd
import lightgbm as lgb
from sklearn.model_selection import train_test_split, StratifiedKFold
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import (precision_recall_curve, roc_curve, auc,
                           classification_report, confusion_matrix,
                           roc_auc_score, f1_score, matthews_corrcoef, accuracy_score, precision_score, recall_score)
import optuna
from optuna.pruners import MedianPruner
import matplotlib.pyplot as plt
import seaborn as sns
import shap
import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_selection import RFE, SelectFromModel
import dask.dataframe as dd

# Deep learning and network security imports
import torch
import torch.nn as nn
import torch.optim as optim
from torch.utils.data import DataLoader, TensorDataset
from scapy.all import IP, TCP, Raw
from scapy.utils import RawPcapReader
from scapy.layers.inet import IP, TCP

# AutoML imports
from flaml import AutoML 

# Local imports
from utils import setup_logging

class Generator(nn.Module):
    def __init__(self, input_dim, output_dim):
        super(Generator, self).__init__()
        self.net = nn.Sequential(
            nn.Linear(input_dim, 256),
            nn.LeakyReLU(0.2),
            nn.Linear(256, 512),
            nn.LeakyReLU(0.2),
            nn.Linear(512, 1024),
            nn.LeakyReLU(0.2),
            nn.Linear(1024, output_dim),
            nn.Tanh()
        )
    
    def forward(self, x):
        return self.net(x)

class Discriminator(nn.Module):
    def __init__(self, input_dim):
        super(Discriminator, self).__init__()
        self.net = nn.Sequential(
            nn.Linear(input_dim, 512),
            nn.LeakyReLU(0.2),
            nn.Linear(512, 256),
            nn.LeakyReLU(0.2),
            nn.Linear(256, 1),
            nn.Sigmoid()
        )
    
    def forward(self, x):
        return self.net(x)

class NetworkIntrusionDetector:
    def __init__(self, model_path: str = None, config_path: str = None):
        """Initialize the NetworkIntrusionDetector with proper error handling"""
        # Initialize variables
        self.model = None
        self.scaler = None  # Initialize as None, will be fit only on training data
        self.feature_names = None
        self.selected_features = None
        self.model_path = model_path or os.path.join(os.path.dirname(__file__), '..', 'models')
        self.config_path = config_path or os.path.join(os.path.dirname(__file__), '..', 'config.yaml')
        self.device = torch.device('cuda' if torch.cuda.is_available() else 'cpu')
        
        # Load configuration
        self.config = self._load_config()
        
        # Setup detailed logging
        self.logger = logging.getLogger(__name__)
        self.logger.setLevel(logging.DEBUG)
        
        # Add file handler for debugging
        debug_log = os.path.join(os.path.dirname(self.model_path), 'debug.log')
        fh = logging.FileHandler(debug_log)
        fh.setLevel(logging.DEBUG)
        formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')
        fh.setFormatter(formatter)
        self.logger.addHandler(fh)
        
        self.logger.info("Initializing NetworkIntrusionDetector...")

    def _load_config(self):
        """Load configuration from YAML file"""
        try:
            with open(self.config_path, 'r') as f:
                config = yaml.safe_load(f)
            return config.get('model_config', {})
        except Exception as e:
            self.logger.warning(f"Failed to load config: {str(e)}. Using defaults.")
            return {}

    def load_model(self):
        """Load trained model, scaler and preprocessing info if they exist"""
        model_lgb_path = os.path.join(self.model_path, 'model.lgb')
        components_path = os.path.join(self.model_path, 'components.joblib')
        
        if os.path.exists(model_lgb_path) and os.path.exists(components_path):
            try:
                # Load LightGBM model
                self.model = lgb.Booster(model_file=model_lgb_path)
                
                # Load additional components
                components = joblib.load(components_path)
                self.scaler = components['scaler']
                self.feature_names = components['feature_names']
                self.selected_features = components['selected_features']
                
                self.logger.info("Model and components loaded successfully")
                return True
            except Exception as e:
                self.logger.error(f"Error loading model: {str(e)}")
                return False
        else:
            self.logger.warning(f"No saved model found at {model_lgb_path} or components at {components_path}")
            return False

    def save_model(self):
        """Save the complete model with all necessary components"""
        try:
            # Create directory if it doesn't exist
            os.makedirs(self.model_path, exist_ok=True)
            
            # Save LightGBM model
            model_lgb_path = os.path.join(self.model_path, 'model.lgb')
            self.model.save_model(model_lgb_path)
            
            # Save additional components
            components = {
                'scaler': self.scaler,
                'feature_names': self.feature_names,
                'selected_features': self.selected_features
            }
            
            components_path = os.path.join(self.model_path, 'components.joblib')
            joblib.dump(components, components_path)
            
            self.logger.info(f"Model saved to {model_lgb_path}")
            self.logger.info(f"Components saved to {components_path}")
            return True
        except Exception as e:
            self.logger.error(f"Error saving model: {str(e)}")
            return False

    def _load_and_preprocess_data(self, data_dir):
        """Load and preprocess the dataset"""
        self.logger.info(f"Loading datasets from {data_dir}...")
        
        try:
            # Load dataset
            df = self.load_iscx_data(data_dir)
            
            # Basic validation
            if df is None or df.empty:
                raise ValueError("No data loaded or empty dataframe")
            
            self.logger.info(f"Loaded dataset with {df.shape[0]} rows and {df.shape[1]} columns")
            
            # Handle missing values
            df = self.handle_infinite_values(df)
            
            # Ensure Label column exists
            if 'Label' not in df.columns:
                raise ValueError("Label column not found in dataset")
            
            # Split features and target
            X = df.drop(columns=['Label'])
            y = df['Label']
            
            # Split data into train, validation, and test sets
            X_train, X_temp, y_train, y_temp = train_test_split(
                X, y, test_size=0.3, random_state=42, stratify=y
            )
            
            X_val, X_test, y_val, y_test = train_test_split(
                X_temp, y_temp, test_size=0.5, random_state=42, stratify=y_temp
            )
            
            self.logger.info(f"Train set: {X_train.shape[0]} samples")
            self.logger.info(f"Validation set: {X_val.shape[0]} samples")
            self.logger.info(f"Test set: {X_test.shape[0]} samples")
            
            return X_train, X_val, X_test, y_train, y_val, y_test
            
        except Exception as e:
            self.logger.error(f"Error in data loading and preprocessing: {str(e)}")
            raise

    def load_iscx_data(self, data_dir: str):
        """Load and combine ISCX datasets with optimized loading"""
        self.logger.info(f"Loading ISCX datasets from {data_dir}...")
        
        try:
            # Get all CSV files
            csv_files = glob.glob(os.path.join(data_dir, "*.csv"))
            
            if not csv_files:
                self.logger.error(f"No CSV files found in {data_dir}")
                return None
                
            self.logger.info(f"Found {len(csv_files)} CSV files")
            
            # Define numeric columns (these should be float)
            numeric_features = [
                'Flow Duration', 'Total Fwd Packets', 'Total Backward Packets',
                'Total Length of Fwd Packets', 'Total Length of Bwd Packets',
                'Fwd Packet Length Max', 'Fwd Packet Length Min', 'Fwd Packet Length Mean',
                'Fwd Packet Length Std', 'Bwd Packet Length Max', 'Bwd Packet Length Min',
                'Bwd Packet Length Mean', 'Bwd Packet Length Std', 'Flow Bytes/s',
                'Flow Packets/s', 'Flow IAT Mean', 'Flow IAT Std', 'Flow IAT Max',
                'Flow IAT Min', 'Fwd IAT Total', 'Fwd IAT Mean', 'Fwd IAT Std',
                'Fwd IAT Max', 'Fwd IAT Min', 'Bwd IAT Total', 'Bwd IAT Mean',
                'Bwd IAT Std', 'Bwd IAT Max', 'Bwd IAT Min'
            ]
            
            # Load each CSV file
            dfs = []
            for file in csv_files:
                try:
                    # First read the header to get column names
                    df = pd.read_csv(file, nrows=0)
                    original_cols = df.columns.tolist()
                    
                    # Create a mapping for column names (strip spaces)
                    col_mapping = {col: col.strip() for col in original_cols}
                    
                    # Prepare dtype dictionary
                    dtypes = {}
                    for col in original_cols:
                        col_stripped = col.strip()
                        if any(feature in col_stripped for feature in numeric_features):
                            dtypes[col] = 'float32'  # Use float32 instead of float64 to save memory
                        else:
                            dtypes[col] = 'str'
                    
                    # Read the file in chunks
                    self.logger.info(f"Loading {file}...")
                    chunks = pd.read_csv(
                        file,
                        dtype=dtypes,
                        encoding='utf-8',
                        on_bad_lines='warn',
                        chunksize=100000  # Process in larger chunks
                    )
                    
                    # Process chunks
                    file_chunks = []
                    for chunk in chunks:
                        # Rename columns (remove spaces)
                        chunk = chunk.rename(columns=col_mapping)
                        
                        # Convert Label to binary (0 for BENIGN, 1 for attacks)
                        label_col = [col for col in chunk.columns if 'Label' in col][0]
                        chunk[label_col] = chunk[label_col].apply(lambda x: 0 if 'BENIGN' in str(x).upper() else 1)
                        
                        # Rename Label column to standardized name
                        if label_col != 'Label':
                            chunk = chunk.rename(columns={label_col: 'Label'})
                        
                        # Convert numeric columns to float32
                        for col in chunk.columns:
                            if col != 'Label' and any(feature in col for feature in numeric_features):
                                chunk[col] = pd.to_numeric(chunk[col], errors='coerce', downcast='float')
                        
                        # Fill NaN values with 0
                        chunk = chunk.fillna(0)
                        
                        file_chunks.append(chunk)
                        
                        # Log progress
                        self.logger.info(f"Processed chunk with {chunk.shape[0]} rows")
                    
                    # Combine chunks for this file
                    df = pd.concat(file_chunks, ignore_index=True)
                    dfs.append(df)
                    self.logger.info(f"Loaded {file} with {df.shape[0]} rows and {df.shape[1]} columns")
                    
                except Exception as e:
                    self.logger.error(f"Error loading {file}: {str(e)}")
                    continue
            
            if not dfs:
                self.logger.error("No valid data files were loaded")
                return None
            
            # Combine all DataFrames
            self.logger.info("Combining all datasets...")
            combined_df = pd.concat(dfs, ignore_index=True)
            
            # Ensure Label is int8 (smallest integer type possible for binary)
            combined_df['Label'] = combined_df['Label'].astype('int8')
            
            # Final memory optimization
            for col in combined_df.columns:
                if col != 'Label':
                    # Try to downcast numeric columns to smallest possible type
                    combined_df[col] = pd.to_numeric(combined_df[col], errors='coerce', downcast='float')
            
            self.logger.info(f"Final dataset: {combined_df.shape[0]} rows and {combined_df.shape[1]} columns")
            self.logger.info(f"Memory usage: {combined_df.memory_usage().sum() / 1024**2:.2f} MB")
            
            return combined_df
            
        except Exception as e:
            self.logger.error(f"Error in loading ISCX data: {str(e)}")
            return None

    def handle_infinite_values(self, df: pd.DataFrame) -> pd.DataFrame:
        """Handle infinite and NaN values in flow features using median"""
        # First convert inf to NaN
        df = df.replace([np.inf, -np.inf], np.nan)
        
        # Get list of numeric columns
        numeric_cols = df.select_dtypes(include=['float64', 'int64']).columns
        
        for feature in numeric_cols:
            if df[feature].isnull().any():
                # Calculate median of non-NaN values
                median_value = df[feature].dropna().median()
                self.logger.debug(f"Replacing NaN in {feature} with median: {median_value}")
                
                # Use proper pandas assignment
                df.loc[:, feature] = df[feature].fillna(median_value)
        
        return df
    
    def remove_highly_correlated_features(self, df: pd.DataFrame, threshold: float = 0.95) -> pd.DataFrame:
        """Remove highly correlated features to reduce dimensionality"""
        # Calculate correlation matrix
        corr_matrix = df.corr().abs()
        
        # Get upper triangle of correlations
        upper = corr_matrix.where(np.triu(np.ones(corr_matrix.shape), k=1).astype(bool))
        
        # Find features with correlation greater than threshold
        to_drop = [column for column in upper.columns if any(upper[column] > threshold)]
        
        self.logger.info(f"Dropping {len(to_drop)} highly correlated features: {to_drop}")
        
        # Save selected features
        self.selected_features = [col for col in df.columns if col not in to_drop]
        
        return df.drop(columns=to_drop)
    
    def preprocess_data(self, X: pd.DataFrame):
        """Preprocess the input data with optimized feature engineering"""
        self.logger.info("Preprocessing data...")
        
        # Drop columns with too many missing values
        missing_thresh = len(X) * 0.5
        X = X.dropna(axis=1, thresh=missing_thresh)
        
        # Fill remaining missing values with median
        X = X.fillna(X.median())
        
        # Handle infinite values
        self.handle_infinite_values(X)
        
        # Quick correlation check - only remove extremely high correlations
        X = self.remove_highly_correlated_features(X, threshold=0.98)
        
        # Scale the features
        if self.scaler is None:
            self.scaler = StandardScaler()
            X = pd.DataFrame(self.scaler.fit_transform(X), columns=X.columns)
        else:
            X = pd.DataFrame(self.scaler.transform(X), columns=X.columns)
        
        return X

    def analyze_feature_importance(self, X: pd.DataFrame, output_dir: str = None):
        """Analyze feature importance using both SHAP and LightGBM"""
        # LightGBM native importance
        lgb_importance = pd.DataFrame({
            'feature': X.columns,
            'importance': self.model.feature_importance('gain')
        }).sort_values('importance', ascending=False)
        
        self.logger.info("\nLightGBM Feature Importance:")
        self.logger.info("\n" + lgb_importance.to_string())
        
        # SHAP importance for deeper insights
        self.logger.info("Calculating SHAP values for detailed feature analysis...")
        explainer = shap.TreeExplainer(self.model)
        shap_values = explainer.shap_values(X)
        
        plt.figure(figsize=(12, 8))
        shap.summary_plot(shap_values, X, plot_type="bar", show=False)
        plt.title("SHAP Feature Importance")
        
        if output_dir:
            plt.savefig(os.path.join(output_dir, 'shap_importance.png'),
                       bbox_inches='tight', dpi=300)
        plt.close()
        
        return {
            'lgb_importance': dict(zip(lgb_importance['feature'], lgb_importance['importance'])),
            'shap_values': shap_values
        }

    def evaluate_model(self, y_true: np.ndarray, y_pred: np.ndarray) -> Dict[str, Any]:
        """Comprehensive model evaluation with multiple metrics"""
        y_pred_binary = (y_pred > 0.5).astype(int)
        
        metrics = {
            'accuracy': accuracy_score(y_true, y_pred_binary),
            'precision': precision_score(y_true, y_pred_binary),
            'recall': recall_score(y_true, y_pred_binary),
            'f1': f1_score(y_true, y_pred_binary),
            'auc_roc': roc_auc_score(y_true, y_pred),
            'mcc': matthews_corrcoef(y_true, y_pred_binary),
            'confusion_matrix': confusion_matrix(y_true, y_pred_binary),
            'classification_report': classification_report(y_true, y_pred_binary)
        }
        
        # Calculate ROC and PR curves
        fpr, tpr, _ = roc_curve(y_true, y_pred)
        precision, recall, _ = precision_recall_curve(y_true, y_pred)
        
        # Plot ROC and PR curves
        fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(15, 5))
        
        # ROC curve
        ax1.plot(fpr, tpr, label=f'ROC (AUC = {metrics["auc_roc"]:.3f})')
        ax1.plot([0, 1], [0, 1], 'k--')
        ax1.set_xlabel('False Positive Rate')
        ax1.set_ylabel('True Positive Rate')
        ax1.set_title('ROC Curve')
        ax1.legend()
        
        # PR curve
        ax2.plot(recall, precision)
        ax2.set_xlabel('Recall')
        ax2.set_ylabel('Precision')
        ax2.set_title('Precision-Recall Curve')
        
        plt.tight_layout()
        plt.savefig('model_performance_curves.png')
        plt.close()
        
        self.logger.info("\nModel Performance Metrics:")
        for metric, value in metrics.items():
            if isinstance(value, (float, int)):
                self.logger.info(f"{metric}: {value:.4f}")
        
        self.logger.info("\nConfusion Matrix:")
        self.logger.info("\n" + str(metrics['confusion_matrix']))
        self.logger.info("\nClassification Report:")
        self.logger.info("\n" + metrics['classification_report'])
        
        return metrics

    def select_features_rfe(self, X: pd.DataFrame, y: pd.Series, n_features_to_select: int = None) -> pd.DataFrame:
        """Select features using Recursive Feature Elimination"""
        self.logger.info("Performing Recursive Feature Elimination...")
        
        if n_features_to_select is None:
            n_features_to_select = int(X.shape[1] * 0.7)  # Select 70% of features by default
        
        # Initialize RFE with RandomForest as estimator
        estimator = RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1)
        rfe = RFE(estimator=estimator, n_features_to_select=n_features_to_select)
        
        # Fit RFE
        rfe.fit(X, y)
        
        # Get selected feature names
        selected_features = X.columns[rfe.support_].tolist()
        self.logger.info(f"Selected {len(selected_features)} features using RFE")
        
        # Log feature ranking
        feature_ranking = pd.DataFrame({
            'feature': X.columns,
            'rank': rfe.ranking_
        }).sort_values('rank')
        self.logger.info("\nFeature ranking (top 15):")
        self.logger.info("\n" + feature_ranking.head(15).to_string())
        
        return X[selected_features]
    
    def train_automl(self, X_train, y_train, X_val, y_val, time_budget=3600):
        """Train model using FLAML AutoML"""
        self.logger.info("Training with FLAML AutoML...")
        
        automl = AutoML()
        settings = {
            'time_budget': time_budget,
            'metric': 'roc_auc',
            'task': 'classification',
            'estimator_list': ['lgbm', 'rf', 'xgboost', 'catboost'],
            'early_stop': True,
            'eval_method': 'holdout',
            'n_jobs': -1
        }
        
        automl.fit(X_train, y_train, 
                  eval_set=(X_val, y_val),
                  **settings)
        
        self.logger.info(f"Best ML leaner: {automl.best_estimator}")
        self.logger.info(f"Best hyperparmeter config: {automl.best_config}")
        self.logger.info(f"Best ROC-AUC score: {automl.best_loss}")
        
        return automl
    
    def train_gan(self, X_train, epochs=100, batch_size=64):
        """Train GAN for generating realistic adversarial samples"""
        input_dim = 100  # Noise dimension
        output_dim = X_train.shape[1]
        
        # Initialize networks
        generator = Generator(input_dim, output_dim).to(self.device)
        discriminator = Discriminator(output_dim).to(self.device)
        
        # Optimizers
        g_optimizer = optim.Adam(generator.parameters(), lr=0.0002)
        d_optimizer = optim.Adam(discriminator.parameters(), lr=0.0002)
        
        # Convert data to torch tensors
        X_tensor = torch.FloatTensor(X_train.values).to(self.device)
        dataset = TensorDataset(X_tensor)
        dataloader = DataLoader(dataset, batch_size=batch_size, shuffle=True)
        
        self.logger.info("Training GAN for adversarial sample generation...")
        for epoch in range(epochs):
            for i, (real_samples,) in enumerate(dataloader):
                batch_size = real_samples.size(0)
                
                # Train Discriminator
                d_optimizer.zero_grad()
                label_real = torch.ones(batch_size, 1).to(self.device)
                label_fake = torch.zeros(batch_size, 1).to(self.device)
                
                z = torch.randn(batch_size, input_dim).to(self.device)
                fake_samples = generator(z)
                d_loss = nn.BCELoss()(discriminator(real_samples), label_real) + \
                         nn.BCELoss()(discriminator(fake_samples.detach()), label_fake)
                d_loss.backward()
                d_optimizer.step()
                
                # Train Generator
                g_optimizer.zero_grad()
                g_loss = nn.BCELoss()(discriminator(fake_samples), label_real)
                g_loss.backward()
                g_optimizer.step()
            
            if (epoch + 1) % 10 == 0:
                self.logger.info(f"Epoch [{epoch+1}/{epochs}], d_loss: {d_loss.item():.4f}, g_loss: {g_loss.item():.4f}")
    
    def generate_adversarial_samples(self, n_samples=1000):
        """Generate realistic adversarial samples using trained GAN"""
        generator = Generator(100, len(self.feature_names)).to(self.device)
        generator.eval()
        with torch.no_grad():
            z = torch.randn(n_samples, 100).to(self.device)
            fake_samples = generator(z)
            return pd.DataFrame(fake_samples.cpu().numpy(), columns=self.feature_names)

    def train(self, data_dir):
        """Main training function with improved error handling and consistency"""
        try:
            # Ensure data_dir is absolute and exists
            data_dir = os.path.abspath(data_dir)
            if not os.path.exists(data_dir):
                data_dir = os.path.join(os.path.dirname(__file__), '..', 'data')
            
            if not os.path.exists(data_dir):
                raise ValueError(f"Data directory not found: {data_dir}")
            
            self.logger.info(f"Starting model training using data from {data_dir}")
            
            # Step 1: Load initial sample of data (30% stratified sample)
            sample_size = self.config.get('initial_sample_size', 0.3)
            df = self._load_data_sample(data_dir, sample_size)
            
            if df is None or len(df) == 0:
                raise ValueError("No data was loaded. Please check the data files and paths.")
            
            # Log data statistics
            self.logger.info(f"Data shape: {df.shape}")
            self.logger.info(f"Label distribution:\n{df['Label'].value_counts(normalize=True)}")
            
            # Step 2: Split data before any preprocessing
            X = df.drop(columns=['Label'])
            y = df['Label']
            
            X_train, X_temp, y_train, y_temp = train_test_split(
                X, y, test_size=0.3, random_state=42, stratify=y
            )
            X_val, X_test, y_val, y_test = train_test_split(
                X_temp, y_temp, test_size=0.5, random_state=42, stratify=y_temp
            )
            
            # Step 3: Feature selection (before scaling to avoid data leakage)
            self.logger.info("Performing feature selection...")
            selected_features = self._select_features(X_train, y_train)
            X_train = X_train[selected_features]
            X_val = X_val[selected_features]
            X_test = X_test[selected_features]
            
            # Step 4: Scale features (fit only on training data)
            self.logger.info("Scaling features...")
            self.scaler = StandardScaler()
            X_train_scaled = pd.DataFrame(
                self.scaler.fit_transform(X_train),
                columns=X_train.columns
            )
            X_val_scaled = pd.DataFrame(
                self.scaler.transform(X_val),
                columns=X_val.columns
            )
            X_test_scaled = pd.DataFrame(
                self.scaler.transform(X_test),
                columns=X_test.columns
            )
            
            # Step 5: Train model with optimized parameters
            self.logger.info("Training LightGBM model...")
            train_data = lgb.Dataset(
                X_train_scaled,
                label=y_train,
                free_raw_data=True
            )
            valid_data = lgb.Dataset(
                X_val_scaled,
                label=y_val,
                reference=train_data,
                free_raw_data=True
            )
            
            # Get parameters from config or use defaults
            params = self.config.get('lgb_params', {
                'boosting_type': 'gbdt',
                'objective': 'binary',
                'metric': 'auc',
                'device': 'gpu',
                'gpu_platform_id': 0,
                'gpu_device_id': 0,
                'num_leaves': 63,
                'max_depth': 12,
                'learning_rate': 0.1,
                'feature_fraction': 0.8,
                'bagging_fraction': 0.8,
                'bagging_freq': 5,
                'min_data_in_leaf': 30,
                'num_threads': os.cpu_count(),
                'verbose': -1,
                'random_state': 42  # Added for reproducibility
            })
            
            # Train with early stopping
            self.model = lgb.train(
                params,
                train_data,
                valid_sets=[valid_data],
                num_boost_round=self.config.get('num_boost_round', 300),
                early_stopping_rounds=self.config.get('early_stopping_rounds', 30),
                callbacks=[lgb.log_evaluation(period=50)]
            )
            
            # Step 6: Evaluate model
            self.logger.info("Evaluating model...")
            y_pred = self.model.predict(X_test_scaled)
            metrics = self.evaluate_model(y_test, y_pred)
            
            for metric, value in metrics.items():
                self.logger.info(f"{metric}: {value:.4f}")
            
            # Step 7: If performance is good, save model
            if metrics['auc'] >= self.config.get('min_auc_threshold', 0.95):
                self.save_model()
                self.logger.info("Model saved successfully!")
            else:
                self.logger.warning("Model performance below threshold, consider using more data or tuning parameters")
            
            return metrics
            
        except Exception as e:
            self.logger.error(f"Training failed: {str(e)}")
            raise

    def _load_data_sample(self, data_dir: str, sample_size: float = 0.3):
        """Load a stratified sample of data using dask for efficiency"""
        import dask.dataframe as dd
        
        try:
            # Get all CSV files
            csv_files = glob.glob(os.path.join(data_dir, "*.csv"))
            self.logger.info(f"Found {len(csv_files)} CSV files in {data_dir}")
            
            if not csv_files:
                raise ValueError(f"No CSV files found in {data_dir}")
            
            # Read first file to get column names and types
            self.logger.info(f"Reading schema from {os.path.basename(csv_files[0])}")
            sample_df = pd.read_csv(csv_files[0], nrows=5)
            columns = [col.strip() for col in sample_df.columns]
            
            # Define dtypes for dask
            dtypes = {}
            for col in columns:
                if col == 'Label' or 'Label' in col:
                    dtypes[col] = 'str'
                elif any(feature in col for feature in self.config.get('numeric_features', [])):
                    dtypes[col] = 'float32'
                else:
                    dtypes[col] = 'str'
            
            self.logger.info(f"Column types configured: {len(dtypes)} columns")
            
            # Read all files as dask dataframes with proper metadata
            dfs = []
            for file in csv_files:
                try:
                    self.logger.info(f"Loading {os.path.basename(file)}...")
                    df = dd.read_csv(
                        file,
                        assume_missing=True,
                        dtype=dtypes,
                        blocksize='64MB'  # Optimize chunk size
                    )
                    
                    # Clean column names
                    df = df.rename(columns={col: col.strip() for col in df.columns})
                    
                    # Find Label column
                    label_cols = [col for col in df.columns if 'Label' in col]
                    if not label_cols:
                        self.logger.warning(f"No Label column found in {os.path.basename(file)}")
                        continue
                    
                    label_col = label_cols[0]
                    self.logger.info(f"Using '{label_col}' as label column")
                    
                    # Convert Label to binary with proper metadata
                    df[label_col] = df[label_col].map(
                        lambda x: 0 if 'BENIGN' in str(x).upper() else 1,
                        meta=(label_col, 'int8')
                    )
                    
                    # Rename Label column if needed
                    if label_col != 'Label':
                        df = df.rename(columns={label_col: 'Label'})
                    
                    dfs.append(df)
                    self.logger.info(f"Successfully loaded {os.path.basename(file)}")
                    
                except Exception as e:
                    self.logger.error(f"Error loading {os.path.basename(file)}: {str(e)}")
                    continue
            
            if not dfs:
                raise ValueError("No valid data files were loaded")
            
            # Combine all dataframes
            self.logger.info(f"Combining {len(dfs)} datasets...")
            ddf = dd.concat(dfs)
            
            # Calculate total size for sampling
            total_size = len(ddf)
            sample_rows = int(total_size * sample_size)
            
            self.logger.info(f"Total rows: {total_size}, taking {sample_size*100:.1f}% sample ({sample_rows} rows)...")
            
            # Take stratified sample
            df = ddf.sample(
                n=sample_rows,
                random_state=42
            ).compute()
            
            # Final cleanup
            self.logger.info("Performing final data cleanup...")
            df['Label'] = df['Label'].astype('int8')
            
            for col in df.columns:
                if col != 'Label':
                    df[col] = pd.to_numeric(df[col], errors='coerce', downcast='float')
            
            # Fill any remaining NaN values
            df = df.fillna(0)
            
            self.logger.info(f"Final dataset shape: {df.shape}")
            self.logger.info(f"Memory usage: {df.memory_usage().sum() / 1024**2:.2f} MB")
            
            return df
            
        except Exception as e:
            self.logger.error(f"Error loading data sample: {str(e)}")
            raise{{ ... }}

def setup_logging():
    """Setup logging configuration"""
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(levelname)s - %(message)s'
    )
    return logging.getLogger(__name__)

def main():
    """Main function to train the model"""
    logger = setup_logging()
    
    try:
        # Initialize detector
        model_path = os.path.join(os.path.dirname(__file__), '..', 'models')
        detector = NetworkIntrusionDetector(model_path)
        
        # Train on data
        data_dir = os.path.join(os.path.dirname(__file__), '..', 'data')
        detector.train(data_dir)
        
    except Exception as e:
        logger.error(f"Training failed: {str(e)}")
        raise

if __name__ == "__main__":
    main()