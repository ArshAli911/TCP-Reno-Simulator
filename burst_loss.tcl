# Create simulator
set ns [new Simulator]

# Trace files
set tracefile [open burst_loss.tr w]
$ns trace-all $tracefile

set namfile [open burst_loss.nam w]
$ns namtrace-all $namfile

# Finish procedure
proc finish {} {
    global ns tracefile namfile
    puts "Simulation finished"

    $ns flush-trace
    close $tracefile
    close $namfile

    exec nam burst_loss.nam &
    exit 0
}

# Nodes
set n0 [$ns node]
set n1 [$ns node]
set n2 [$ns node]

# Links
$ns duplex-link $n0 $n1 1Mb 10ms DropTail
$ns duplex-link $n1 $n2 1Mb 10ms DropTail

# Queue limit
$ns queue-limit $n1 $n2 20

# -------------------------
# LOSS MODEL (BURST CONTROL)
# -------------------------

set loss_module [new ErrorModel]
$loss_module set unit pkt
$loss_module set rate_ 0.0   ;# initially no loss

$ns lossmodel $loss_module $n1 $n2

# -------------------------
# TCP RENO
# -------------------------
set tcp [new Agent/TCP/Reno]
$ns attach-agent $n0 $tcp

set sink [new Agent/TCPSink]
$ns attach-agent $n2 $sink

$ns connect $tcp $sink

# FTP traffic
set ftp [new Application/FTP]
$ftp attach-agent $tcp

# -------------------------
# SCHEDULE EVENTS
# -------------------------

# Start traffic
$ns at 0.5 "$ftp start"

# Introduce burst loss
$ns at 2.0 "$loss_module set rate_ 0.3"   ;# heavy loss
$ns at 3.0 "$loss_module set rate_ 0.0"   ;# recovery

# Another burst
$ns at 3.5 "$loss_module set rate_ 0.5"
$ns at 4.0 "$loss_module set rate_ 0.0"

# Stop traffic
$ns at 4.5 "$ftp stop"
$ns at 5.0 "finish"

# Run
puts "Running burst loss simulation..."
$ns run