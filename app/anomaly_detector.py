import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import LabelEncoder

class NetworkAnomalyDetector:
    def __init__(self, contamination=0.01):
        """
        Initializes the AI model. 
        Contamination dictates the expected percentage of anomalies in the dataset.
        """
        self.model = IsolationForest(
            n_estimators=100, 
            contamination=contamination, 
            random_state=42
        )
        self.le_src = LabelEncoder()
        self.le_dst = LabelEncoder()
        
    def preprocess(self, df):
        """
        Transforms categorical IP addresses into numerical values required by the ML model.
        """
        df_processed = df.copy()
        
        # Fit and transform IPs into numerical labels
        df_processed['src_ip_encoded'] = self.le_src.fit_transform(df_processed['src_ip'])
        df_processed['dst_ip_encoded'] = self.le_dst.fit_transform(df_processed['dst_ip'])
        
        # Select numerical features for training
        features = [
            'src_ip_encoded', 'dst_ip_encoded', 'length', 
            'ttl', 'protocol', 'src_port', 'dst_port', 'tcp_flags'
        ]
        return df_processed[features]
        
    def detect(self, df):
        """
        Runs the Isolation Forest algorithm to flag anomalies.
        """
        if df.empty:
            return df
            
        X = self.preprocess(df)
        
        # Fit the model and predict (-1 signifies an anomaly, 1 signifies normal traffic)
        df['anomaly_score'] = self.model.fit_predict(X)
        
        # Filter and return only the anomalous packets
        anomalies = df[df['anomaly_score'] == -1].copy()
        return anomalies