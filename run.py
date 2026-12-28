import os

from app import create_app

app = create_app()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    is_prod = (app.config.get("ACADEMIXHIVE_ENV") == "production")
    is_debug = bool(app.config.get("DEBUG", False)) and not is_prod
    use_reloader = is_debug and not is_prod
    app.run(host="0.0.0.0", port=port, debug=is_debug, use_reloader=use_reloader)