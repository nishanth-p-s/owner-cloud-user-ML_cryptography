import torch.nn as nn
import torch
import torch.optim as optim
from utils import inv_dict



class SimpleModel(nn.Module):
    def __init__(self, d_in,d_h,d_out):
        super(SimpleModel, self).__init__()
        self.hidden = nn.Linear(d_in, d_h)   # Hidden layer: 2x3000 inputs -> 128 neurons
        self.output = nn.Linear(d_h, d_out)   # Output layer: 128 neurons -> 6 output
        self.relu = nn.ReLU()           # Activation functions
        
    def forward(self, x):
        h = self.relu(self.hidden(x))
        y = self.output(h)
        return y



def run_model(X, model_file_path, model_config):

    d_in = model_config["d_in"]
    d_h = model_config["d_h"]
    d_out = model_config["d_out"]

    model = SimpleModel(d_in, d_h, d_out)
    state_dict = torch.load(model_file_path, weights_only=True) 
    model.load_state_dict(state_dict)
    model.eval()

    # Evaluate Query 
    with torch.no_grad():
        output = model(X)
    y_class = output.argmax().item()
    print("Predicted y_class =", y_class)
    y_label_map = model_config["label_map"]
    y_label_map_inv = inv_dict(y_label_map) 
    prediction = y_label_map_inv[y_class]

    return {
                "prediction_class":y_class,
                "prediction":prediction,
               "logits": output.tolist() #Not exactly logits here, but yeahh !
                }
    