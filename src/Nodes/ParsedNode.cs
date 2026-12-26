using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;

namespace SingBoxMerger
{
    public class ParsedNode
    {
        public bool Selected { get; set; }
        public string Tag { get; set; }
        public string Type { get; set; }
        public string Server { get; set; }
        public string Source { get; set; }
        public bool IsEndpoint { get; set; }
        public string Latency { get; set; }
        public int? LatencyMs { get; set; }
        public Dictionary<string, object> Raw { get; set; }
    }
}
