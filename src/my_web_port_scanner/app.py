from flask import Flask, render_template, request, Response
import threading
import webbrowser
import csv
import io

from my_web_port_scanner.scanner import scan_ports


def create_app():
    app = Flask(__name__, template_folder="templates", static_folder="static")

    # mémoire simple du dernier scan
    app.config["LAST_SCAN"] = None

    @app.route("/", methods=["GET", "POST"])
    def index():
        form_values = {
            "target": "",
            "start_port": 1,
            "end_port": 1024,
            "timeout": 0.3,
            "max_workers": 100,
        }

        data = None
        error = None
        chart_ports = []
        chart_times = []

        if request.method == "POST":
            try:
                form_values["target"] = request.form.get("target", "").strip()
                form_values["start_port"] = int(request.form.get("start_port", 1))
                form_values["end_port"] = int(request.form.get("end_port", 1024))
                form_values["timeout"] = float(request.form.get("timeout", 0.3))
                form_values["max_workers"] = int(request.form.get("max_workers", 100))

                data = scan_ports(
                    target=form_values["target"],
                    start_port=form_values["start_port"],
                    end_port=form_values["end_port"],
                    timeout=form_values["timeout"],
                    max_workers=form_values["max_workers"],
                )

                app.config["LAST_SCAN"] = data

                chart_ports = [item["port"] for item in data["open_ports"]]
                chart_times = [item["response_time_ms"] for item in data["open_ports"]]

            except Exception as e:
                error = str(e)

        return render_template(
            "index.html",
            form_values=form_values,
            data=data,
            error=error,
            chart_ports=chart_ports,
            chart_times=chart_times,
        )

    @app.route("/export/csv")
    def export_csv():
        data = app.config.get("LAST_SCAN")

        if not data:
            return "Aucun scan disponible à exporter.", 400

        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(["port", "status", "service", "response_time_ms"])

        for item in data["results"]:
            writer.writerow([
                item["port"],
                item["status"],
                item["service"],
                item["response_time_ms"],
            ])

        csv_content = output.getvalue()
        output.close()

        filename = f"scan_{data['target']}_{data['start_port']}_{data['end_port']}.csv"

        return Response(
            csv_content,
            mimetype="text/csv",
            headers={
                "Content-Disposition": f"attachment; filename={filename}"
            },
        )

    return app


def main():
    app = create_app()

    def open_browser():
        webbrowser.open_new("http://127.0.0.1:5000/")

    threading.Timer(1.0, open_browser).start()
    app.run(debug=True)


if __name__ == "__main__":
    main()