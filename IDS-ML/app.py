from flask import Flask, render_template
import joblib
import random

app = Flask(__name__)

try:
    model = joblib.load("model/model.pkl")
except:
    model = None

@app.route("/")
def dashboard():

    if model:
        sample_data = [[random.randint(1, 100)] * 10]
        prediction = model.predict(sample_data)
        result = prediction[0]
    else:
        result = "Model not trained yet"

    return render_template(
        "index.html",
        prediction=result
    )

if __name__ == "__main__":
    app.run(debug=True)