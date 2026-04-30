from __future__ import annotations

import csv
from collections import Counter
from pathlib import Path


TRACE_COLUMNS = [
    "event",
    "time_s",
    "from_node",
    "to_node",
    "packet_type",
    "packet_size_bytes",
    "flags",
    "flow_id",
    "source_address",
    "destination_address",
    "sequence_number",
    "packet_id",
]

EVENT_NAMES = {
    "+": "enqueue",
    "-": "dequeue",
    "r": "receive",
    "d": "drop",
}

LOSS_WINDOWS = [
    {"start_s": 2.0, "end_s": 3.0, "loss_rate": 0.3},
    {"start_s": 3.5, "end_s": 4.0, "loss_rate": 0.5},
]


def parse_trace_line(line: str, line_number: int) -> dict[str, str] | None:
    parts = line.split()
    if not parts:
        return None
    if len(parts) != len(TRACE_COLUMNS):
        raise ValueError(
            f"Line {line_number} has {len(parts)} fields; expected {len(TRACE_COLUMNS)}: {line.rstrip()}"
        )
    return dict(zip(TRACE_COLUMNS, parts))


def format_float(value: float) -> str:
    return f"{value:.6f}"


def get_loss_window(time_s: float) -> dict[str, float] | None:
    for window in LOSS_WINDOWS:
        if window["start_s"] <= time_s <= window["end_s"]:
            return window
    return None


def write_fixed_width_table(path: Path, rows: list[dict[str, str]], columns: list[str]) -> None:
    widths = {
        column: max(len(column), *(len(row[column]) for row in rows)) if rows else len(column)
        for column in columns
    }
    lines = []
    lines.append("  ".join(column.ljust(widths[column]) for column in columns))
    lines.append("  ".join("-" * widths[column] for column in columns))
    for row in rows:
        lines.append("  ".join(row[column].ljust(widths[column]) for column in columns))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_csv_with_fallback(path: Path, rows: list[dict[str, str]], columns: list[str]) -> Path:
    try:
        output_path = path
        output_file = output_path.open("w", encoding="utf-8", newline="")
    except PermissionError:
        output_path = path.with_name(f"{path.stem}_latest{path.suffix}")
        output_file = output_path.open("w", encoding="utf-8", newline="")

    with output_file:
        writer = csv.DictWriter(output_file, fieldnames=columns)
        writer.writeheader()
        writer.writerows(rows)

    return output_path


def main() -> None:
    input_path = Path("burst_loss.tr")
    csv_path = Path("burst_loss_table.csv")
    table_trace_path = Path("burst_loss_table.tr")
    summary_path = Path("burst_loss_summary.txt")
    packet_loss_csv_path = Path("burst_loss_packet_loss.csv")
    packet_loss_table_path = Path("burst_loss_packet_loss.txt")

    rows: list[dict[str, str]] = []
    packet_first_seen: dict[str, dict[str, str]] = {}
    dropped_packets: list[dict[str, str]] = []
    total_received_tcp_bytes = 0
    first_tcp_receive_time: float | None = None
    last_tcp_receive_time: float | None = None
    event_counts: Counter[str] = Counter()
    packet_type_counts: Counter[str] = Counter()

    with input_path.open("r", encoding="utf-8") as trace_file:
        for line_number, line in enumerate(trace_file, start=1):
            row = parse_trace_line(line, line_number)
            if row is None:
                continue

            current_time = float(row["time_s"])
            packet_size = int(row["packet_size_bytes"])
            packet_key = row["packet_id"]
            row["event_name"] = EVENT_NAMES.get(row["event"], "unknown")

            if packet_key not in packet_first_seen:
                packet_first_seen[packet_key] = {
                    "packet_start_time_s": row["time_s"],
                    "packet_start_event": row["event"],
                    "packet_start_event_name": row["event_name"],
                    "packet_start_from_node": row["from_node"],
                    "packet_start_to_node": row["to_node"],
                }

            is_delivered_tcp = (
                row["event"] == "r"
                and row["packet_type"] == "tcp"
                and row["to_node"] == "2"
            )
            if is_delivered_tcp:
                total_received_tcp_bytes += packet_size
                if first_tcp_receive_time is None:
                    first_tcp_receive_time = current_time
                last_tcp_receive_time = current_time

            if first_tcp_receive_time is None or current_time <= first_tcp_receive_time:
                throughput_kbps = 0.0
            else:
                elapsed = current_time - first_tcp_receive_time
                throughput_kbps = (total_received_tcp_bytes * 8) / elapsed / 1000

            row["received_tcp_bytes_at_node_2"] = str(total_received_tcp_bytes)
            row["throughput_kbps"] = format_float(throughput_kbps)
            row["is_packet_dropped"] = "no"
            row["drop_no"] = ""
            row["packet_start_time_s"] = ""
            row["packet_start_event"] = ""
            row["drop_time_s"] = ""
            row["packet_delay_to_drop_s"] = ""
            row["drop_from_node"] = ""
            row["drop_to_node"] = ""
            row["burst_start_time_s"] = ""
            row["burst_loss_rate"] = ""
            row["delay_from_burst_start_s"] = ""
            row["total_packets_dropped_so_far"] = str(len(dropped_packets))

            event_counts[row["event_name"]] += 1
            packet_type_counts[row["packet_type"]] += 1

            if row["event"] == "d":
                first_seen = packet_first_seen[packet_key]
                packet_start_time = float(first_seen["packet_start_time_s"])
                window = get_loss_window(current_time)
                if window is None:
                    burst_start_time = ""
                    burst_loss_rate = ""
                    delay_from_burst_start = ""
                else:
                    burst_start_time = format_float(window["start_s"])
                    burst_loss_rate = format_float(window["loss_rate"])
                    delay_from_burst_start = format_float(current_time - window["start_s"])

                dropped_packets.append(
                    {
                        "drop_no": str(len(dropped_packets) + 1),
                        "packet_id": row["packet_id"],
                        "sequence_number": row["sequence_number"],
                        "packet_type": row["packet_type"],
                        "packet_size_bytes": row["packet_size_bytes"],
                        "flow_id": row["flow_id"],
                        "source_address": row["source_address"],
                        "destination_address": row["destination_address"],
                        "packet_start_time_s": first_seen["packet_start_time_s"],
                        "packet_start_event": first_seen["packet_start_event_name"],
                        "drop_time_s": row["time_s"],
                        "packet_delay_to_drop_s": format_float(current_time - packet_start_time),
                        "drop_from_node": row["from_node"],
                        "drop_to_node": row["to_node"],
                        "burst_start_time_s": burst_start_time,
                        "burst_loss_rate": burst_loss_rate,
                        "delay_from_burst_start_s": delay_from_burst_start,
                    }
                )
                row["is_packet_dropped"] = "yes"
                row["drop_no"] = str(len(dropped_packets))
                row["packet_start_time_s"] = first_seen["packet_start_time_s"]
                row["packet_start_event"] = first_seen["packet_start_event_name"]
                row["drop_time_s"] = row["time_s"]
                row["packet_delay_to_drop_s"] = format_float(current_time - packet_start_time)
                row["drop_from_node"] = row["from_node"]
                row["drop_to_node"] = row["to_node"]
                row["burst_start_time_s"] = burst_start_time
                row["burst_loss_rate"] = burst_loss_rate
                row["delay_from_burst_start_s"] = delay_from_burst_start
                row["total_packets_dropped_so_far"] = str(len(dropped_packets))

            rows.append(row)

    output_columns = [
        "event",
        "event_name",
        "time_s",
        "from_node",
        "to_node",
        "packet_type",
        "packet_size_bytes",
        "flags",
        "flow_id",
        "source_address",
        "destination_address",
        "sequence_number",
        "packet_id",
        "received_tcp_bytes_at_node_2",
        "throughput_kbps",
        "is_packet_dropped",
        "drop_no",
        "packet_start_time_s",
        "packet_start_event",
        "drop_time_s",
        "packet_delay_to_drop_s",
        "drop_from_node",
        "drop_to_node",
        "burst_start_time_s",
        "burst_loss_rate",
        "delay_from_burst_start_s",
        "total_packets_dropped_so_far",
    ]

    with csv_path.open("w", encoding="utf-8", newline="") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=output_columns)
        writer.writeheader()
        writer.writerows(rows)

    with table_trace_path.open("w", encoding="utf-8", newline="") as table_file:
        writer = csv.DictWriter(table_file, fieldnames=output_columns, delimiter="\t")
        writer.writeheader()
        writer.writerows(rows)

    packet_loss_columns = [
        "drop_no",
        "packet_id",
        "sequence_number",
        "packet_type",
        "packet_size_bytes",
        "flow_id",
        "source_address",
        "destination_address",
        "packet_start_time_s",
        "packet_start_event",
        "drop_time_s",
        "packet_delay_to_drop_s",
        "drop_from_node",
        "drop_to_node",
        "burst_start_time_s",
        "burst_loss_rate",
        "delay_from_burst_start_s",
    ]

    actual_packet_loss_csv_path = write_csv_with_fallback(
        packet_loss_csv_path,
        dropped_packets,
        packet_loss_columns,
    )

    write_fixed_width_table(packet_loss_table_path, dropped_packets, packet_loss_columns)

    if first_tcp_receive_time is None or last_tcp_receive_time is None or last_tcp_receive_time <= first_tcp_receive_time:
        average_throughput_kbps = 0.0
    else:
        duration = last_tcp_receive_time - first_tcp_receive_time
        average_throughput_kbps = (total_received_tcp_bytes * 8) / duration / 1000

    summary_lines = [
        "Burst Loss Trace Summary",
        "========================",
        f"Input trace: {input_path}",
        f"CSV table: {csv_path}",
        f"Tabular trace: {table_trace_path}",
        "",
        f"Total trace rows: {len(rows)}",
        f"Event counts: {dict(event_counts)}",
        f"Packet type counts: {dict(packet_type_counts)}",
        f"Received TCP bytes at node 2: {total_received_tcp_bytes}",
        f"Total packets dropped: {len(dropped_packets)}",
        f"Average TCP throughput at node 2: {average_throughput_kbps:.6f} Kbps",
        f"Packet loss table: {packet_loss_table_path}",
        f"Packet loss CSV: {actual_packet_loss_csv_path}",
        "",
        "Throughput definition:",
        "Running throughput is calculated from received TCP packets at destination node 2:",
        "throughput_kbps = received_tcp_bytes_at_node_2 * 8 / elapsed_time / 1000",
        "where elapsed_time starts at the first received TCP packet at node 2.",
    ]
    summary_path.write_text("\n".join(summary_lines) + "\n", encoding="utf-8")

    print(f"Wrote {csv_path}")
    print(f"Wrote {table_trace_path}")
    print(f"Wrote {actual_packet_loss_csv_path}")
    print(f"Wrote {packet_loss_table_path}")
    print(f"Wrote {summary_path}")
    print(f"Total packets dropped: {len(dropped_packets)}")
    print(f"Average TCP throughput at node 2: {average_throughput_kbps:.6f} Kbps")


if __name__ == "__main__":
    main()
