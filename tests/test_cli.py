from ioc_bot import __main__ as cli

def test_cli_prints_verdict(monkeypatch, capsys):
    fake = {"indicator": "8.8.8.8", "type": "ip", "virustotal": None, "abuseipdb": None, "verdict": "clean"}
    monkeypatch.setattr(cli, "enrich", lambda raw: fake)


    exit_code = cli.main(["8.8.8.8"])
    out = capsys.readouterr().out

    assert exit_code == 0
    assert "8.8.8.8" in out
    assert "CLEAN" in out


def test_cli_reports_errors_and_exists_1(monkeypatch, capsys):
    def boom(raw):
        raise ValueError("VirusTotal API key not found")

    monkeypatch.setattr(cli, "enrich", boom)

    exit_code = cli.main(["8.8.8.8"])
    err = capsys.readouterr().err

    assert exit_code == 1
    assert "API key" in err