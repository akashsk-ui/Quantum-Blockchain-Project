import oqs
import json
from flask import Flask, request

app = Flask(__name__)

@app.route("/sign", methods=["POST"])
def sign():
    data = request.json
    message = data["hash"].encode()
    
    with oqs.Signature("Dilithium2") as sig:
        public_key, secret_key = sig.generate_keypair()
        signature = sig.sign(message, secret_key)
        return json.dumps({"signature": signature.hex()})

if __name__ == "__main__":
    app.run(port=6000)