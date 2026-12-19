$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Speech
$format = [System.Speech.AudioFormat.SpeechAudioFormatInfo]::new(48000, [System.Speech.AudioFormat.AudioBitsPerSample]::Sixteen, [System.Speech.AudioFormat.AudioChannel]::Mono)
$buffer = [IO.MemoryStream]::new()
$voice = [System.Speech.Synthesis.SpeechSynthesizer]::new()
try {
    $voice.SelectVoiceByHints('NotSet','NotSet',0,[cultureinfo]'en-US')
    $voice.SetOutputToAudioStream($buffer, $format)
    $voice.Speak('Hello world.')
    $buffer.WriteTo([Console]::OpenStandardOutput())
} finally {
    $voice.Dispose()
    $buffer.Dispose()
}
