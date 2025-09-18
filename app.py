import hashlib
import json
import datetime
import uuid
from flask import Flask, request, jsonify, render_template
from flask_sqlalchemy import SQLAlchemy
import cv2
import numpy as np
import tensorflow as tf
from sklearn.ensemble import IsolationForest
import base64
import io
from PIL import Image

# Initialize Flask app
app = Flask(__name__)
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///identity.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
db = SQLAlchemy(app)

# Simulated blockchain (in production would use Ethereum/Hyperledger)
class Block:
    def __init__(self, index, timestamp, data, previous_hash):
        self.index = index
        self.timestamp = timestamp
        self.data = data
        self.previous_hash = previous_hash
        self.hash = self.calculate_hash()

    def calculate_hash(self):
        block_string = f"{self.index}{self.timestamp}{json.dumps(self.data)}{self.previous_hash}"
        return hashlib.sha256(block_string.encode()).hexdigest()

class Blockchain:
    def __init__(self):
        self.chain = [self.create_genesis_block()]
        
    def create_genesis_block(self):
        return Block(0, datetime.datetime.now(), {"genesis": True}, "0")
    
    def add_block(self, data):
        previous_block = self.chain[-1]
        new_block = Block(len(self.chain), datetime.datetime.now(), data, previous_block.hash)
        self.chain.append(new_block)
        return new_block
    
    def is_valid(self):
        for i in range(1, len(self.chain)):
            current = self.chain[i]
            previous = self.chain[i-1]
            
            if current.hash != current.calculate_hash():
                return False
            if current.previous_hash != previous.hash:
                return False
        return True

# Database models
class User(db.Model):
    id = db.Column(db.String(36), primary_key=True)
    public_key = db.Column(db.String(64), unique=True, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.datetime.utcnow)
    
class Credential(db.Model):
    id = db.Column(db.String(36), primary_key=True)
    user_id = db.Column(db.String(36), db.ForeignKey('user.id'), nullable=False)
    credential_type = db.Column(db.String(50), nullable=False)
    data_hash = db.Column(db.String(64), nullable=False)
    issued_at = db.Column(db.DateTime, default=datetime.datetime.utcnow)
    revoked = db.Column(db.Boolean, default=False)
    
class VerificationRequest(db.Model):
    id = db.Column(db.String(36), primary_key=True)
    verifier_id = db.Column(db.String(50), nullable=False)
    user_id = db.Column(db.String(36), db.ForeignKey('user.id'), nullable=False)
    status = db.Column(db.String(20), default='pending')  # pending, approved, rejected
    requested_data = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.datetime.utcnow)

# AI Models (simplified versions)
class DocumentVerifier:
    def __init__(self):
        # In a real implementation, this would be a trained model
        self.template_paths = {
            'passport': 'templates/passport_template.jpg',
            'driver_license': 'templates/driver_license_template.jpg'
        }
    
    def verify_document(self, document_image, doc_type):
        # Simple verification by comparing to template (would use ML in production)
        try:
            # Convert base64 to image
            if isinstance(document_image, str) and document_image.startswith('data:image'):
                document_image = document_image.split(',')[1]
            img_data = base64.b64decode(document_image)
            image = Image.open(io.BytesIO(img_data))
            image = np.array(image)
            
            # Simple check - in production would use feature matching or ML
            if image.shape[0] > 100 and image.shape[1] > 100:
                return True, "Document verified successfully"
            else:
                return False, "Document appears invalid"
        except Exception as e:
            return False, f"Document verification error: {str(e)}"

class BiometricVerifier:
    def __init__(self):
        # Load pre-trained face detection model (would use more sophisticated model in production)
        self.face_cascade = cv2.CascadeClassifier(cv2.data.haarcascades + 'haarcascade_frontalface_default.xml')
    
    def verify_biometrics(self, image_data, reference_data=None):
        try:
            # Convert base64 to image
            if isinstance(image_data, str) and image_data.startswith('data:image'):
                image_data = image_data.split(',')[1]
            img_data = base64.b64decode(image_data)
            image = Image.open(io.BytesIO(img_data))
            image_np = np.array(image)
            
            # Convert to grayscale for face detection
            gray = cv2.cvtColor(image_np, cv2.COLOR_BGR2GRAY)
            
            # Detect faces
            faces = self.face_cascade.detectMultiScale(gray, 1.1, 4)
            
            if len(faces) > 0:
                return True, "Biometric verification successful"
            else:
                return False, "No face detected"
        except Exception as e:
            return False, f"Biometric verification error: {str(e)}"

class FraudDetector:
    def __init__(self):
        # Initialize anomaly detection model
        self.model = IsolationForest(contamination=0.1)
        # This would be trained on historical data in production
        self.fraud_patterns = []
    
    def detect_fraud(self, verification_data):
        # Simple rule-based fraud detection (would use ML in production)
        suspicious_patterns = [
            'multiple_quick_attempts',
            'geolocation_mismatch',
            'device_mismatch'
        ]
        
        # Check for suspicious patterns
        for pattern in suspicious_patterns:
            if pattern in verification_data and verification_data[pattern]:
                return True, f"Suspicious pattern detected: {pattern}"
        
        return False, "No fraud detected"

# Initialize components
blockchain = Blockchain()
document_verifier = DocumentVerifier()
biometric_verifier = BiometricVerifier()
fraud_detector = FraudDetector()

# Routes
@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/register', methods=['POST'])
def register_user():
    data = request.json
    user_id = str(uuid.uuid4())
    public_key = data.get('public_key')
    
    if not public_key:
        return jsonify({'error': 'Public key is required'}), 400
    
    # Create new user
    new_user = User(id=user_id, public_key=public_key)
    db.session.add(new_user)
    db.session.commit()
    
    # Add to blockchain
    blockchain_data = {
        'action': 'user_registration',
        'user_id': user_id,
        'public_key': public_key,
        'timestamp': datetime.datetime.now().isoformat()
    }
    block = blockchain.add_block(blockchain_data)
    
    return jsonify({
        'message': 'User registered successfully',
        'user_id': user_id,
        'block_hash': block.hash
    }), 201

@app.route('/api/issue-credential', methods=['POST'])
def issue_credential():
    data = request.json
    user_id = data.get('user_id')
    credential_type = data.get('credential_type')
    credential_data = data.get('credential_data')
    
    if not all([user_id, credential_type, credential_data]):
        return jsonify({'error': 'Missing required fields'}), 400
    
    # Verify user exists
    user = User.query.get(user_id)
    if not user:
        return jsonify({'error': 'User not found'}), 404
    
    # Create credential hash
    data_hash = hashlib.sha256(json.dumps(credential_data).encode()).hexdigest()
    credential_id = str(uuid.uuid4())
    
    # Store credential
    new_credential = Credential(
        id=credential_id,
        user_id=user_id,
        credential_type=credential_type,
        data_hash=data_hash
    )
    db.session.add(new_credential)
    db.session.commit()
    
    # Add to blockchain
    blockchain_data = {
        'action': 'credential_issuance',
        'credential_id': credential_id,
        'user_id': user_id,
        'credential_type': credential_type,
        'data_hash': data_hash,
        'timestamp': datetime.datetime.now().isoformat()
    }
    block = blockchain.add_block(blockchain_data)
    
    return jsonify({
        'message': 'Credential issued successfully',
        'credential_id': credential_id,
        'block_hash': block.hash
    }), 201

@app.route('/api/verify-identity', methods=['POST'])
def verify_identity():
    data = request.json
    user_id = data.get('user_id')
    verifier_id = data.get('verifier_id')
    document_image = data.get('document_image')
    biometric_data = data.get('biometric_data')
    requested_data = data.get('requested_data', [])
    
    if not all([user_id, verifier_id, document_image, biometric_data]):
        return jsonify({'error': 'Missing required fields'}), 400
    
    # Create verification request
    verification_id = str(uuid.uuid4())
    new_request = VerificationRequest(
        id=verification_id,
        verifier_id=verifier_id,
        user_id=user_id,
        requested_data=json.dumps(requested_data)
    )
    db.session.add(new_request)
    db.session.commit()
    
    # Step 1: Document verification
    doc_success, doc_message = document_verifier.verify_document(document_image, 'passport')
    
    # Step 2: Biometric verification
    bio_success, bio_message = biometric_verifier.verify_biometrics(biometric_data)
    
    # Step 3: Fraud detection
    fraud_data = {
        'user_id': user_id,
        'verification_time': datetime.datetime.now().isoformat(),
        'verifier_id': verifier_id
    }
    is_fraud, fraud_message = fraud_detector.detect_fraud(fraud_data)
    
    # Determine overall verification status
    if doc_success and bio_success and not is_fraud:
        status = 'approved'
        message = 'Identity verified successfully'
    else:
        status = 'rejected'
        message = f'Verification failed: {doc_message}, {bio_message}, {fraud_message}'
    
    # Update verification request
    new_request.status = status
    db.session.commit()
    
    # Add to blockchain
    blockchain_data = {
        'action': 'identity_verification',
        'verification_id': verification_id,
        'user_id': user_id,
        'verifier_id': verifier_id,
        'status': status,
        'timestamp': datetime.datetime.now().isoformat()
    }
    block = blockchain.add_block(blockchain_data)
    
    return jsonify({
        'verification_id': verification_id,
        'status': status,
        'message': message,
        'document_verification': {'success': doc_success, 'message': doc_message},
        'biometric_verification': {'success': bio_success, 'message': bio_message},
        'fraud_detection': {'is_fraud': is_fraud, 'message': fraud_message},
        'block_hash': block.hash
    }), 200

@app.route('/api/blockchain', methods=['GET'])
def get_blockchain():
    chain_data = []
    for block in blockchain.chain:
        chain_data.append({
            'index': block.index,
            'timestamp': block.timestamp.isoformat(),
            'data': block.data,
            'previous_hash': block.previous_hash,
            'hash': block.hash
        })
    return jsonify({'chain': chain_data, 'length': len(chain_data)}), 200

@app.route('/api/user/<user_id>', methods=['GET'])
def get_user(user_id):
    user = User.query.get(user_id)
    if not user:
        return jsonify({'error': 'User not found'}), 404
    
    credentials = Credential.query.filter_by(user_id=user_id).all()
    credential_list = [{
        'id': cred.id,
        'type': cred.credential_type,
        'issued_at': cred.issued_at.isoformat(),
        'revoked': cred.revoked
    } for cred in credentials]
    
    return jsonify({
        'user_id': user.id,
        'public_key': user.public_key,
        'created_at': user.created_at.isoformat(),
        'credentials': credential_list
    }), 200

if __name__ == '__main__':
    with app.app_context():
        db.create_all()
    app.run(debug=True, port=5000)