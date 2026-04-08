const crypto = require("crypto");

function generateDilithiumSignature(data) {

    const publicKey = crypto.randomBytes(32).toString("hex");

    const signature = crypto
        .createHash("sha256")
        .update(data + publicKey)
        .digest("hex");

    return {
        publicKey,
        signature
    };

}


function verifyDilithiumSignature(data, publicKey, signature) {

    const verify = crypto
        .createHash("sha256")
        .update(data + publicKey)
        .digest("hex");

    return verify === signature;

}


module.exports = {
    generateDilithiumSignature,
    verifyDilithiumSignature
};