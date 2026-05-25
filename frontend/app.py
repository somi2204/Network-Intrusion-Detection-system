from flask import Flask, request, jsonify
from flask_cors import CORS
import joblib
import pandas as pd
import datetime

# Initialize Flask app
app = Flask(__name__)
CORS(app)

# Load the trained model
rf_model = joblib.load('random_forest.pkl')
logistic_model = joblib.load('lr.pkl')
mlp_model = joblib.load('mlp.pkl')
xgb_model = joblib.load('xgb.pkl')


# Define expected feature order (must match training data)
FEATURES = [
    'Destination Port', 'Flow Duration', 'Total Fwd Packets', 'Total Backward Packets',
    'Total Length of Fwd Packets', 'Total Length of Bwd Packets',
    'Fwd Packet Length Max', 'Fwd Packet Length Min', 'Fwd Packet Length Mean',
    'Fwd Packet Length Std', 'Bwd Packet Length Max', 'Bwd Packet Length Min',
    'Bwd Packet Length Mean', 'Bwd Packet Length Std', 'Flow Bytes/s', 'Flow Packets/s',
    'Flow IAT Mean', 'Flow IAT Std', 'Flow IAT Max', 'Flow IAT Min', 'Fwd IAT Total',
    'Fwd IAT Mean', 'Fwd IAT Std', 'Fwd IAT Max', 'Fwd IAT Min', 'Bwd IAT Total',
    'Bwd IAT Mean', 'Bwd IAT Std', 'Bwd IAT Max', 'Bwd IAT Min', 'Fwd PSH Flags',
    'Bwd PSH Flags', 'Fwd URG Flags', 'Bwd URG Flags', 'Fwd Header Length',
    'Bwd Header Length', 'Fwd Packets/s', 'Bwd Packets/s', 'Min Packet Length',
    'Max Packet Length', 'Packet Length Mean', 'Packet Length Std',
    'Packet Length Variance', 'FIN Flag Count', 'SYN Flag Count', 'RST Flag Count',
    'PSH Flag Count', 'ACK Flag Count', 'URG Flag Count', 'CWE Flag Count',
    'ECE Flag Count', 'Down/Up Ratio', 'Average Packet Size', 'Avg Fwd Segment Size',
    'Avg Bwd Segment Size', 'Fwd Header Length.1', 'Fwd Avg Bytes/Bulk',
    'Fwd Avg Packets/Bulk', 'Fwd Avg Bulk Rate', 'Bwd Avg Bytes/Bulk',
    'Bwd Avg Packets/Bulk', 'Bwd Avg Bulk Rate', 'Subflow Fwd Packets',
    'Subflow Fwd Bytes', 'Subflow Bwd Packets', 'Subflow Bwd Bytes',
    'Init_Win_bytes_forward', 'Init_Win_bytes_backward', 'act_data_pkt_fwd',
    'min_seg_size_forward', 'Active Mean', 'Active Std', 'Active Max', 'Active Min',
    'Idle Mean', 'Idle Std', 'Idle Max', 'Idle Min'
]

def get_prediction(model, input_json):
    df = pd.DataFrame([input_json], columns=FEATURES)
    pred = model.predict(df)
    return pred[0]

@app.route('/')
def index():
    return "NIDS Multi-Model API is running"

@app.route('/predict/<model_name>', methods=['POST'])
def predict(model_name):
    data = request.get_json(force=True)
    try:
        if model_name == 'rf':
            result = get_prediction(rf_model, data)
        elif model_name == 'logistic':
            result = get_prediction(logistic_model, data)
        elif model_name == 'mlp':
            result = get_prediction(mlp_model, data)
        elif model_name == 'xgb':
            result = get_prediction(xgb_model, data)
        else:
            return jsonify({'success': False, 'error': 'Invalid model name'})
            
        return jsonify({'success': True, 'model': model_name, 'prediction': int(result), 'timestamp': datetime.datetime.now().isoformat(),
    'alert': "Possible Attack" if result == 1 else "Normal"})
        
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})

if __name__ == '__main__':
    app.run(debug=True)