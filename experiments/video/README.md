How the demo video was made. `cap.py` runs the real commands and saves their output, `site.js` takes a picture of the real website, `say.py` speaks
the script with [Kokoro](https://github.com/thewh1teagle/kokoro-onnx), a free speech model, and `rend.js` draws `stage.html` frame by frame for ffmpeg.
The recordings and the sentence times are filled in near the top of the script in `stage.html`. The GitHub scene redraws the message of the real check.
