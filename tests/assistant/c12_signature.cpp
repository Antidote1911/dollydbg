using SampleCount = unsigned short;
using Score = long;

struct Batch { long sum; };

[[gnu::noinline]] Score weightedScore(const Batch* batch, SampleCount divisor)
{
    return batch->sum / divisor;
}

int main(int argc, char**)
{
    Batch batch{100};
    return static_cast<int>(weightedScore(&batch, static_cast<SampleCount>(argc - 1)));
}
